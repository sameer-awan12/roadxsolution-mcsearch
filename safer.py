"""Live FMCSA SAFER Company Snapshot fetching, parsing and classification.

Uses the public SAFER query endpoint:
  https://safer.fmcsa.dot.gov/query.asp?searchtype=ANY
    &query_type=queryCarrierSnapshot&query_param=MC_MX|USDOT&query_string=<id>

Egress IPs (SAFER rate-limits/blocks a single IP after a burst):
scan/bulk fetches try proxies (ROAD_PROXIES, rotated) -> direct ->
relays (ROAD_SAFER_RELAY_URLS, comma-separated, round-robin; the older
single ROAD_SAFER_RELAY_URL still works). Single searches go direct
first and only fall back to proxies/relays when direct fails. A
403/429 cools that one egress down (exponential, capped) and the fetch
rotates to the next IP; when every egress is cooling, scan fetches
return rate_limited without touching SAFER and the scan engine pauses
and retries those MCs instead of recording Errors. Connections are
pooled in one shared requests.Session. There is no free proxy list:
ROAD_PROXIES pins proxies explicitly, otherwise fetches go
direct/relay. Each relay must run on a different service/account to
actually add an IP (see cloudflare-worker.js).
"""
import concurrent.futures
import copy
import logging
import os
import re
import threading
import time
import random
import requests
from bs4 import BeautifulSoup

_log = logging.getLogger(__name__)

SAFER_URL = "https://safer.fmcsa.dot.gov/query.asp"
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
DELAY = 0.15         # seconds between SAFER requests per worker (plus jitter)
try:
    DELAY = max(0.0, float(os.environ.get("ROAD_SAFER_DELAY", DELAY)))
except (TypeError, ValueError):
    pass
MAX_RETRIES = 3
BACKOFF = (5, 15, 30)  # seconds per retry on 429/503/5xx or network error

# --- SAFER relays (extra egress IPs) ---------------------------------------
# SAFER answers HTTP 403 to Render's shared egress IP (verified live
# 2026-11-22) and rate-limits any single IP after a burst of scan
# requests. Each relay is a tiny forwarder (see cloudflare-worker.js) on
# a DIFFERENT egress IP, so a blocked IP does not stop the scan.
# Configure one or many, comma-separated:
#   ROAD_SAFER_RELAY_URLS=https://relay1.example,https://relay2.example
# The older single ROAD_SAFER_RELAY_URL still works; when both are set
# both are used, de-duplicated. IMPORTANT: relays only add IPs when each
# runs on a different service/account — several relays on the same
# account/egress still share one IP and get blocked together.
# Read per call so tests / a dashboard env change need no reimport.


def _safer_relay_urls():
    urls = []
    for env_name in ("ROAD_SAFER_RELAY_URLS", "ROAD_SAFER_RELAY_URL"):
        raw = os.environ.get(env_name, "")
        for part in raw.split(","):
            url = part.strip().rstrip("/")
            if url and url not in urls:
                urls.append(url)
    return urls


def _safer_relay_url():
    """First configured relay URL, or '' (back-compat single-relay API)."""
    urls = _safer_relay_urls()
    return urls[0] if urls else ""


# Round-robin cursor so consecutive fetches start from different relays
# and load does not pile onto the first relay's IP.
_RELAY_ROTATION = {"idx": 0, "lock": threading.Lock()}


def _relay_attempt_order():
    """Configured relay URLs, rotated round-robin for this fetch."""
    urls = _safer_relay_urls()
    if len(urls) < 2:
        return urls
    with _RELAY_ROTATION["lock"]:
        start = _RELAY_ROTATION["idx"] % len(urls)
        _RELAY_ROTATION["idx"] += 1
    return urls[start:] + urls[:start]


def _relay_headers():
    """Headers for a relay request: browser headers plus the shared
    secret the Worker checks (X-Roadx-Relay-Secret), when
    ROAD_RELAY_SECRET is set in the environment. When unset, no secret
    header is sent, so an older plain Worker (no secret configured)
    keeps working — set the same secret on the app and on every relay
    Worker to stop anyone who learns a relay URL from burning its
    free quota. The secret is never committed to the repo."""
    headers = dict(HEADERS)
    secret = (os.environ.get("ROAD_RELAY_SECRET") or "").strip()
    if secret:
        headers["X-Roadx-Relay-Secret"] = secret
    return headers


# --- per-egress SAFER cooldown (circuit breaker) ---------------------------
# SAFER rate-limits / blocks an egress IP after a burst of scan requests
# (~500 fast checks from one IP): from then on EVERY check through that
# IP answers HTTP 403/429. Without a cooldown the scan kept hammering
# the blocked IP, every remaining MC was recorded as an Error, and the
# block only got longer. Now a 403/429 trips a cooldown for THAT egress
# only (direct / each relay / each proxy; exponential base, 2x, 4x, ...
# capped): fetches skip cooling egresses and try the next IP, and only
# when every egress is cooling does a scan/bulk fetch return a
# rate_limited error immediately WITHOUT touching SAFER — the scan
# engine then pauses and retries those MCs after the cooldown instead
# of recording them as Errors (see app.run_scan). A successful SAFER
# answer resets that egress's strike count. Single searches
# (direct_first=True) are exempt from the entry check — one explicit
# user search still tries direct + relays and fails fast — but their
# 403/429 still trips the cooldown for the scans. Tune / shrink in
# tests with ROAD_SAFER_COOLDOWN_BASE / ROAD_SAFER_COOLDOWN_MAX (seconds,
# read per trip so tests can set tiny values without reimporting).
_COOLDOWNS = {}   # egress key -> {"until": monotonic, "strikes": int}
_COOLDOWN_LOCK = threading.Lock()


def _egress_key(kind, value):
    return "direct" if kind == "direct" else "%s:%s" % (kind, value)


def _cooldown_seconds(strikes):
    try:
        base = float(os.environ.get("ROAD_SAFER_COOLDOWN_BASE", "30"))
    except (TypeError, ValueError):
        base = 30.0
    try:
        cap = float(os.environ.get("ROAD_SAFER_COOLDOWN_MAX", "240"))
    except (TypeError, ValueError):
        cap = 240.0
    base = max(0.0, base)
    cap = max(base, cap)
    return min(cap, base * (2 ** max(0, strikes - 1)))


def _cooldown_trip(key):
    """Record a SAFER 403/429 for one egress: start/extend its cooldown.
    Returns the cooldown length in seconds."""
    with _COOLDOWN_LOCK:
        entry = _COOLDOWNS.setdefault(key, {"until": 0.0, "strikes": 0})
        entry["strikes"] += 1
        secs = _cooldown_seconds(entry["strikes"])
        entry["until"] = max(entry["until"], time.monotonic() + secs)
        return secs


def _egress_cooling(key):
    with _COOLDOWN_LOCK:
        entry = _COOLDOWNS.get(key)
        return bool(entry and entry["until"] > time.monotonic())


def cooldown_remaining():
    """Seconds until at least one egress (direct / a relay / a known
    proxy) is usable again; 0 when any egress is already available.
    The scan engine pauses for this long when every IP is blocked."""
    keys = {"direct"}
    keys.update("relay:" + u for u in _safer_relay_urls())
    now = time.monotonic()
    with _COOLDOWN_LOCK:
        keys.update(k for k in _COOLDOWNS if k.startswith("proxy:"))
        remaining = []
        for key in keys:
            entry = _COOLDOWNS.get(key)
            left = (entry["until"] - now) if entry else 0.0
            if left <= 0:
                return 0.0
            remaining.append(left)
    return min(remaining) if remaining else 0.0


def _cooldown_reset(key):
    with _COOLDOWN_LOCK:
        _COOLDOWNS.pop(key, None)


def clear_cooldown():
    """Reset every egress cooldown (tests / admin recovery)."""
    with _COOLDOWN_LOCK:
        _COOLDOWNS.clear()


# --- pooled HTTP session ---------------------------------------------------
# requests.get() opens a fresh TCP+TLS connection for every SAFER check;
# at scan volume that handshake is a large slice of each check's time.
# One shared Session reuses pooled connections (urllib3's pool is
# thread-safe; we send no cookies, so sharing across scan workers is
# safe). The pool is sized well past the scan worker count so an
# abandoned hung attempt (see _request_with_deadline) cannot starve it.
# Tests stub requests.get — honour a replaced requests.get so those
# doubles keep working; production always uses the pooled session.
_ORIGINAL_REQUESTS_GET = requests.get
_SESSION = None
_SESSION_LOCK = threading.Lock()


def _pooled_session():
    global _SESSION
    if _SESSION is None:
        with _SESSION_LOCK:
            if _SESSION is None:
                session = requests.Session()
                adapter = requests.adapters.HTTPAdapter(
                    pool_connections=8, pool_maxsize=32, max_retries=0)
                session.mount("http://", adapter)
                session.mount("https://", adapter)
                _SESSION = session
    return _SESSION


def _http_get(url, **kwargs):
    if requests.get is not _ORIGINAL_REQUESTS_GET:
        return requests.get(url, **kwargs)
    return _pooled_session().get(url, **kwargs)

# --- hard fetch deadlines ------------------------------------------------
# Render logs (2026-11-21) proved the `requests` timeout does NOT bound
# the TCP connect / TLS handshake phase when going through a proxy: the
# single gunicorn worker hung there until Gunicorn killed it after ~30 s
# (WORKER TIMEOUT -> bare 500, 7 times in 2 hours). So every outbound
# call ALSO runs in a daemon thread with a hard wall-clock deadline
# that cannot be bypassed: on expiry the hung thread is abandoned and
# the attempt fails fast instead of stalling the request.
# Per-attempt deadline + whole-call budget for SAFER snapshot/name
# fetches: a single lookup can then take at most ~20 s, and an auto-mode
# search (USDOT + MC) at most ~40 s — both well under the 120 s
# gunicorn timeout. Census (owner name) is a single call, capped at 10 s.
SAFER_CONNECT_TIMEOUT = 5    # requests (connect, read) tuple, first defence
SAFER_READ_TIMEOUT = 20
SAFER_ATTEMPT_DEADLINE = 10  # hard seconds per attempt
SAFER_TOTAL_BUDGET = 20      # hard seconds for one fetch_snapshot/search call
CENSUS_CONNECT_TIMEOUT = 5
CENSUS_READ_TIMEOUT = 10
CENSUS_HARD_DEADLINE = 10    # hard seconds for one officer lookup


def _request_with_deadline(fn, deadline):
    """Run fn() (a requests.get call) in a daemon thread and wait at most
    `deadline` seconds. Returns (result, error, timed_out).

    The thread is abandoned on timeout (daemon, so it can never block
    process exit); the socket op inside it ends on its own when the OS
    gives up. `error` is the exception fn() raised, or None.
    """
    box = {}

    def _run():
        try:
            box["result"] = fn()
        except Exception as exc:  # noqa: BLE001 - returned via box
            box["error"] = exc

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout=deadline)
    if t.is_alive():
        return None, None, True
    if "error" in box:
        return None, box["error"], False
    if "result" not in box:
        # Thread ended without a result (e.g. killed by SystemExit) —
        # treat it as a failure, never as a success.
        return None, RuntimeError("request thread ended without a result"), False
    return box["result"], None, False

# --- proxies -------------------------------------------------------------
# No free proxy list: the unauthenticated ProxyScrape feed was a trust
# exposure and the pool was empty in practice anyway, so scans already
# go direct — the fetch only cost ~0.6 s per load to re-validate.
# ROAD_PROXIES (comma-separated http://host:port) still pins proxies
# explicitly; otherwise every fetch is direct.
PROXY_CACHE_TTL = 600  # seconds
_PROXY_POOL = {"list": [], "fetched_at": 0.0, "idx": 0,
               "lock": threading.Lock()}

# --- proxy health-check ---------------------------------------------------
# Env-provided proxies (ROAD_PROXIES) are probed once (in parallel,
# hard-budgeted) and only proxies that answer fast are kept, fastest
# first — a dead paid proxy must not stall a search. Validation runs
# at most once per PROXY_CACHE_TTL, and a direct-first search never
# pays for it on the happy path (the pool is only loaded after direct
# fails).
PROXY_PROBE_URL = "https://example.com"  # tiny, reliable HTTPS endpoint
PROXY_PROBE_TIMEOUT = (2, 3)   # (connect, read) per probe
PROXY_PROBE_DEADLINE = 3       # hard seconds per probe
PROXY_PROBE_WORKERS = 10
PROXY_VALIDATE_MAX = 30        # max proxies probed per refresh
PROXY_GOOD_TARGET = 10         # stop once this many good proxies found
PROXY_VALIDATION_BUDGET = 10   # hard seconds for the whole validation


def _probe_proxy(proxy):
    """One probe: GET a tiny HTTPS page through `proxy`. Returns
    (proxy, latency_seconds) when the proxy answers, else None.
    Any HTTP response counts — even a 4xx proves the proxy works."""
    t0 = time.monotonic()

    def _get():
        return requests.get(PROXY_PROBE_URL, headers=HEADERS,
                            timeout=PROXY_PROBE_TIMEOUT,
                            proxies={"http": proxy, "https": proxy})

    resp, _err, timed_out = _request_with_deadline(_get,
                                                   deadline=PROXY_PROBE_DEADLINE)
    if timed_out or resp is None:
        return None
    return proxy, time.monotonic() - t0


def _validate_proxies(proxies):
    """Probe a raw proxy list in parallel; keep only proxies that
    answer within the probe deadline, fastest first. Bounded by
    PROXY_VALIDATION_BUDGET in total: stops early once enough good
    proxies are found, and never waits for stragglers. Returns []
    when none answer (callers then fetch direct)."""
    candidates = list(dict.fromkeys(proxies))  # de-dupe, keep order
    random.shuffle(candidates)
    candidates = candidates[:PROXY_VALIDATE_MAX]
    if not candidates:
        return []
    good = []
    started = time.time()
    ex = concurrent.futures.ThreadPoolExecutor(
        max_workers=PROXY_PROBE_WORKERS)
    try:
        futs = {ex.submit(_probe_proxy, p): p for p in candidates}
        try:
            for fut in concurrent.futures.as_completed(
                    futs, timeout=PROXY_VALIDATION_BUDGET):
                res = fut.result()
                if res is not None:
                    good.append(res)
                if len(good) >= PROXY_GOOD_TARGET:
                    break
                if time.time() - started >= PROXY_VALIDATION_BUDGET:
                    break
        except TimeoutError:
            pass
    finally:
        # Do not wait for stragglers: each probe is already hard-bounded
        # at PROXY_PROBE_DEADLINE, so running ones finish within ~3 s.
        ex.shutdown(wait=False, cancel_futures=True)
    good.sort(key=lambda item: item[1])
    return [p for p, _lat in good]


def _load_proxies():
    """Proxy list: ROAD_PROXIES env (comma-separated http://host:port)
    only — there is no free-list fallback. The fresh list is
    health-checked once per PROXY_CACHE_TTL (see _validate_proxies)
    and cached — callers only ever see proxies that answered fast.
    Returns [] when proxies are disabled (ROAD_NO_PROXY=1) or none
    could be loaded/validated — callers then fetch direct."""
    if os.environ.get("ROAD_NO_PROXY") == "1":
        return []
    now = time.time()
    with _PROXY_POOL["lock"]:
        if _PROXY_POOL["list"] and now - _PROXY_POOL["fetched_at"] < PROXY_CACHE_TTL:
            return list(_PROXY_POOL["list"])
    raw = []
    env = os.environ.get("ROAD_PROXIES", "").strip()
    if env:
        raw = [p.strip() for p in env.split(",") if p.strip()]
    # Health-check the fresh list (bounded, ~10 s max): dead/slow
    # proxies never reach the rotation. An empty result just means
    # "fetch direct" — callers already handle that.
    good = _validate_proxies(raw) if raw else []
    with _PROXY_POOL["lock"]:
        _PROXY_POOL["list"] = good
        _PROXY_POOL["fetched_at"] = now
    return list(good)


def _next_proxy(proxies):
    """Round-robin pick from the pool (thread-safe); None = direct."""
    if not proxies:
        return None
    with _PROXY_POOL["lock"]:
        proxy = proxies[_PROXY_POOL["idx"] % len(proxies)]
        _PROXY_POOL["idx"] += 1
    return proxy

# --- SAFER snapshot cache (single / bulk searches only) -------------------
# A repeat search for the same MC/USDOT hits this in-memory cache instead
# of SAFER: a cached repeat answers in ~10 ms instead of ~2-3 s.
# 15-minute TTL, keyed by (param, identifier), max 1,000 entries with
# oldest-first eviction (dict insertion order; a hit moves its key to
# the end, so the cache is roughly LRU). ONLY successful, found records
# are cached — errors and "not found" answers are never cached (a
# not-found MC may be registered later; an error may clear on retry).
# SCANS NEVER USE THE CACHE: run_scan / run_motus must always fetch
# live SAFER data, so app.py passes use_cache=False explicitly
# (_safe_check_mc / _safe_check_usdot) — a scan that reused cached
# data would silently miss carriers whose authority changed.
SNAPSHOT_CACHE_TTL = 900   # seconds (15 minutes)
SNAPSHOT_CACHE_MAX = 1000
_SNAPSHOT_CACHE = {}       # (param, identifier) -> (fetched_at, record)
_SNAPSHOT_CACHE_LOCK = threading.Lock()


def _snapshot_cache_get(key):
    """Cached record for `key`, or None (miss / stale entry dropped).
    Returns a deep copy — callers mutate records (status, notes), and
    the cached copy must stay pristine."""
    with _SNAPSHOT_CACHE_LOCK:
        entry = _SNAPSHOT_CACHE.get(key)
        if entry is None:
            return None
        fetched_at, rec = entry
        if time.monotonic() - fetched_at > SNAPSHOT_CACHE_TTL:
            del _SNAPSHOT_CACHE[key]
            return None
        # Hit: move to the end so eviction drops the least-recently-used.
        _SNAPSHOT_CACHE[key] = _SNAPSHOT_CACHE.pop(key)
        return copy.deepcopy(rec)


def _snapshot_cache_put(key, rec):
    """Store a successful, found record (deep copy — the caller's rec
    is mutated after this returns). Evicts the oldest entry when full."""
    with _SNAPSHOT_CACHE_LOCK:
        if key in _SNAPSHOT_CACHE:
            del _SNAPSHOT_CACHE[key]
        elif len(_SNAPSHOT_CACHE) >= SNAPSHOT_CACHE_MAX:
            _SNAPSHOT_CACHE.pop(next(iter(_SNAPSHOT_CACHE)))
        _SNAPSHOT_CACHE[key] = (time.monotonic(), copy.deepcopy(rec))


def clear_snapshot_cache():
    """Empty the snapshot cache (tests; also handy after a SAFER outage
    if stale data is ever suspected — a restart clears it too)."""
    with _SNAPSHOT_CACHE_LOCK:
        _SNAPSHOT_CACHE.clear()

# SAFER cargo names that map to the "fresh" and "reefer" categories.
FRESH_CARGO = {"Fresh Produce"}
REEFER_CARGO = {"Refrigerated Food", "Meat", "Dairy"}
# Non-freight cargo that never counts as a match for dispatching.
NON_FREIGHT_CARGO = {"Passengers"}


def cargo_categories(cargo_list):
    """Normalise a list of SAFER cargo names to ['general'|'fresh'|'reefer']."""
    cats = set()
    for c in cargo_list:
        c = c.strip()
        if not c or c in NON_FREIGHT_CARGO:
            continue
        if c in FRESH_CARGO:
            cats.add("fresh")
        elif c in REEFER_CARGO:
            cats.add("reefer")
        else:
            cats.add("general")
    return sorted(cats)


def _clean(text):
    if not text:
        return ""
    text = text.replace("\xa0", " ").replace("&nbsp;", " ")
    return re.sub(r"\s+", " ", text).strip()


def _field_value(soup, label):
    """Find a <TH> whose text starts with `label` and return the next <TD> text."""
    for th in soup.find_all("th"):
        t = _clean(th.get_text())
        if t.rstrip(":").lower() == label.lower():
            td = th.find_next_sibling("td")
            if td is not None:
                return _clean(td.get_text(" ", strip=True))
    return ""


def parse_snapshot(html, mc_number):
    """Parse a SAFER Company Snapshot page into a record dict.

    Returns a dict with keys: found, inactive, legal_name, dba_name,
    entity_type, usdot_status, usdot_number, authority_status,
    mc_number, address_line1, city, state, phone, power_units,
    cargo_carried (list of names), cargo_categories (list).
    """
    soup = BeautifulSoup(html, "html.parser")
    title = _clean(soup.title.get_text()) if soup.title else ""
    rec = {
        "found": True,
        "inactive": False,
        "legal_name": "",
        "dba_name": "",
        "entity_type": "",
        "usdot_status": "",
        "usdot_number": "",
        "authority_status": "",
        "mc_number": str(mc_number),
        "address_line1": "",
        "city": "",
        "state": "",
        "phone": "",
        "power_units": "",
        "cargo_carried": [],
        "cargo_categories": [],
        "raw_title": title,
    }
    if "RECORD NOT FOUND" in title.upper():
        rec["found"] = False
        return rec
    if "RECORD INACTIVE" in title.upper() or "IS INACTIVE IN THE SAFER DATABASE" in html.upper():
        rec["found"] = True
        rec["inactive"] = True
        return rec

    rec["legal_name"] = _field_value(soup, "Legal Name")
    rec["dba_name"] = _field_value(soup, "DBA Name")
    rec["entity_type"] = _field_value(soup, "Entity Type")
    rec["usdot_status"] = _field_value(soup, "USDOT Status")
    rec["usdot_number"] = _field_value(soup, "USDOT Number")
    rec["authority_status"] = _field_value(soup, "Operating Authority Status")
    # Authority value looks like "AUTHORIZED FOR: Motor Carrier of Property ..."
    rec["authority_status"] = re.sub(
        r"\s*For Licensing and Insurance details click here\.?\s*$",
        "", rec["authority_status"])
    mc_field = _field_value(soup, "MC/MX/FF Number(s)")
    m = re.search(r"MC-(\d+)", mc_field)
    if m:
        rec["mc_number"] = m.group(1)
    rec["phone"] = _field_value(soup, "Phone")
    rec["power_units"] = _field_value(soup, "Power Units")

    # Physical address: the TD holds "44 JADWIN RD<br> KINGSTON, OH 45644"
    # — split on the line break so street / city / state stay separate.
    addr = _field_value(soup, "Physical Address")
    addr_lines = []
    for th in soup.find_all("th"):
        if _clean(th.get_text()).rstrip(":").lower() == "physical address":
            td = th.find_next_sibling("td")
            if td is not None:
                addr_lines = [l.strip() for l in
                              td.get_text("\n", strip=True).split("\n") if l.strip()]
            break
    if len(addr_lines) >= 2:
        rec["address_line1"] = addr_lines[0]
        m = re.match(r"^(.*?),\s*([A-Z]{2})\s*\d{5}", addr_lines[1])
        if m:
            rec["city"] = m.group(1).strip()
            rec["state"] = m.group(2).strip()
    else:
        rec["address_line1"] = addr
        m = re.search(r"([A-Za-z .'\-]+?),\s*([A-Z]{2})\s*\d{5}", addr)
        if m:
            rec["city"] = m.group(1).strip().split()[-1]
            rec["state"] = m.group(2).strip()

    # Cargo Carried: only X-marked items inside the Cargo Carried section.
    cargo = []
    anchor = soup.find("a", href=re.compile(r"#Cargo", re.I))
    if anchor is not None:
        section = anchor.find_parent("tr")
        if section is not None:
            # The checklist table follows this row; scan forward until the
            # next section header row (class querylabelbkg with a link).
            node = section
            for _ in range(400):
                node = node.find_next("tr")
                if node is None:
                    break
                # stop at the next top-level section header
                hdr = node.find("td", class_="querylabelbkg")
                if hdr is not None and node.find("a", class_="querylabel"):
                    # only stop if this is a new section, not the cargo one
                    if "Cargo" not in _clean(hdr.get_text()):
                        break
                for td in node.find_all("td", class_="queryfield"):
                    if _clean(td.get_text()) == "X":
                        sib = td.find_next_sibling("td")
                        if sib is not None:
                            name = _clean(sib.get_text(" ", strip=True))
                            if name:
                                cargo.append(name)
            # de-duplicate, keep order
            seen = set()
            cargo = [c for c in cargo if not (c in seen or seen.add(c))]
    rec["cargo_carried"] = cargo
    rec["cargo_categories"] = cargo_categories(cargo)
    return rec


# --- egress attempt plan ---------------------------------------------------
# One fetch tries each egress IP at most once, in this order:
#   scan / bulk (direct_first=False): proxies (rotated, up to
#     MAX_RETRIES) -> direct -> relays (round-robin). Proxies first so
#     bulk volume spreads over IPs; relays last as extra IPs.
#   single search (direct_first=True): direct first (fast when Render's
#     IP is not blocked); proxies + relays are loaded lazily only when
#     direct fails, so the happy path pays no proxy-validation cost.
# Egresses in cooldown (recent 403/429) are skipped in scan/bulk mode;
# a single explicit search tries each egress once regardless (fails
# fast, per-IP rate-limited in app.py). When every egress is cooling,
# a scan/bulk fetch returns rate_limited immediately without touching
# SAFER and the scan engine pauses + retries (app.run_scan).


def _attempt_plan(direct_first):
    """(attempts, extend) — attempts is a list of (kind, value) egresses;
    extend(attempts) lazily appends proxies + relays (single searches)."""
    attempts = []
    seen = set()

    def _add(kind, value, skip_cooling=None):
        # Scan/bulk skips cooling egresses; a single explicit search
        # (direct_first) tries each egress once regardless — it fails
        # fast, is rate-limited per user IP in app.py, and a success
        # resets that egress's cooldown early.
        if skip_cooling is None:
            skip_cooling = not direct_first
        key = _egress_key(kind, value)
        if key in seen:
            return
        if skip_cooling and _egress_cooling(key):
            return
        seen.add(key)
        attempts.append((kind, value))

    def _add_proxies_and_relays():
        proxies = _load_proxies()
        for _ in range(MAX_RETRIES):
            proxy = _next_proxy(proxies)
            if proxy:
                _add("proxy", proxy)
        for url in _relay_attempt_order():
            _add("relay", url)

    if direct_first:
        _add("direct", None)
        extended = []

        def extend():
            if not extended:
                extended.append(True)
                _add_proxies_and_relays()
    else:
        proxies = _load_proxies()
        for _ in range(MAX_RETRIES):
            proxy = _next_proxy(proxies)
            if proxy:
                _add("proxy", proxy)
        _add("direct", None)
        for url in _relay_attempt_order():
            _add("relay", url)

        def extend():
            pass

    return attempts, extend


def _egress_request(kind, value, params):
    """One SAFER GET through one egress. Returns the response."""
    url = SAFER_URL
    req_proxies = None
    req_headers = HEADERS
    if kind == "relay":
        url = value + "/query.asp"
        req_headers = _relay_headers()
    elif kind == "proxy":
        req_proxies = {"http": value, "https": value}
    return _http_get(url, params=params, headers=req_headers,
                     timeout=(SAFER_CONNECT_TIMEOUT, SAFER_READ_TIMEOUT),
                     proxies=req_proxies)


def fetch_snapshot(identifier, param="MC_MX", delay=DELAY,
                   direct_first=False, use_cache=True):
    """Fetch one SAFER snapshot. Returns (record_dict, error_or_None).

    record_dict has the parse_snapshot shape plus fetch_error, error,
    rate_limited / cooldown_rejected flags, and (after classify in
    check_mc/check_usdot) qualified, status, note.

    use_cache=True (single / bulk searches): a successful, found
    record is served from the 15-minute in-memory cache on repeat
    lookups. use_cache=False (scans): always fetch live.

    direct_first=True (single searches): direct first, proxies/relays
    only on failure. False (scans/bulk): proxies -> direct -> relays,
    skipping any egress in cooldown; all cooling = instant
    rate_limited result, no SAFER request at all.
    """
    cache_key = (param, str(identifier))
    if use_cache:
        cached = _snapshot_cache_get(cache_key)
        if cached is not None:
            return cached, None
    params = {
        "searchtype": "ANY",
        "query_type": "queryCarrierSnapshot",
        "query_param": param,
        "query_string": str(identifier),
    }
    attempts, extend = _attempt_plan(direct_first)
    if not attempts:
        # Every egress IP is in cooldown: do not touch SAFER. The scan
        # engine pauses for cooldown_remaining() and retries this MC;
        # it must not be recorded as a final Error yet.
        err = ("HTTP 403 from SAFER (all egress IPs are cooling down "
               "after rate-limiting; retry after the cooldown)")
        rec = _error_record(identifier, err)
        rec["rate_limited"] = True
        rec["cooldown_rejected"] = True
        return rec, err

    last_err = None
    rate_limited = False
    started = time.time()
    attempt = 0
    while attempt < len(attempts):
        kind, value = attempts[attempt]
        attempt += 1
        # Whole-call budget: hung attempts can never exceed
        # SAFER_TOTAL_BUDGET, so one lookup cannot stall its request.
        remaining = SAFER_TOTAL_BUDGET - (time.time() - started)
        if remaining <= 0:
            break
        resp, err, timed_out = _request_with_deadline(
            lambda _k=kind, _v=value: _egress_request(_k, _v, params),
            deadline=min(SAFER_ATTEMPT_DEADLINE, remaining))
        if timed_out:
            last_err = "Fetch timed out (connection stalled)"
            if kind == "proxy" and not direct_first:
                # A hung proxy will never answer: drop the remaining
                # proxies, keep direct + relays.
                attempts = attempts[:attempt] + [
                    a for a in attempts[attempt:] if a[0] != "proxy"]
        elif err is not None:
            # Dead proxy / network error: rotate immediately — the next
            # attempt is a different IP, waiting helps nothing.
            last_err = "Fetch error: %s" % err
        elif resp.status_code in (403, 429):
            # This egress IP is blocked / rate-limited: cool THAT IP
            # down and rotate to the next egress at once. No same-IP
            # retry; when no egress is left, return rate_limited so
            # the scan pauses and retries after the cooldown.
            last_err = "HTTP %s from SAFER" % resp.status_code
            rate_limited = True
            _cooldown_trip(_egress_key(kind, value))
            extend()
            if attempt < len(attempts):
                continue
            _log.warning("SAFER fetch failed for %s %s: %s",
                         param, identifier, last_err)
            rec = _error_record(identifier, last_err)
            rec["rate_limited"] = True
            return rec, last_err
        elif resp.status_code == 503 or resp.status_code >= 500:
            # SAFER itself is struggling: keep the backoff between IPs.
            last_err = "HTTP %s from SAFER" % resp.status_code
            extend()
            if attempt < len(attempts):
                wait = BACKOFF[min(attempt - 1, len(BACKOFF) - 1)]
                remaining = SAFER_TOTAL_BUDGET - (time.time() - started)
                if remaining <= 0:
                    break
                time.sleep(min(wait, remaining))
                continue
            _log.warning("SAFER fetch failed for %s %s: %s",
                         param, identifier, last_err)
            return _error_record(identifier, last_err), last_err
        else:
            try:
                resp.raise_for_status()
            except requests.RequestException as exc:
                last_err = "Fetch error: %s" % exc
            else:
                _cooldown_reset(_egress_key(kind, value))
                rec = parse_snapshot(resp.text, identifier)
                rec["fetch_error"] = False
                rec["error"] = ""
                rec["rate_limited"] = False
                rec["cooldown_rejected"] = False
                if use_cache and rec.get("found"):
                    _snapshot_cache_put(cache_key, rec)
                if delay:
                    time.sleep(delay + random.uniform(0, 0.1))
                return rec, None
        extend()
    _log.warning("SAFER fetch failed for %s %s: %s",
                 param, identifier, last_err or "Fetch error")
    rec = _error_record(identifier, last_err or "Fetch error")
    rec["rate_limited"] = rate_limited
    return rec, last_err


def _error_record(identifier, error):
    return {
        "found": False, "inactive": False, "legal_name": "", "dba_name": "",
        "entity_type": "", "usdot_status": "", "usdot_number": "",
        "authority_status": "", "mc_number": str(identifier),
        "address_line1": "", "city": "", "state": "", "phone": "",
        "power_units": "", "cargo_carried": [], "cargo_categories": [],
        "raw_title": "", "fetch_error": True, "error": error or "Fetch error",
        "rate_limited": False, "cooldown_rejected": False,
    }


def classify(rec, selected_cargo=("general", "fresh", "reefer")):
    """Classify a parsed SAFER record.

    Returns (status, note, qualified_bool). Statuses:
      Qualified | Not Found | Skip — Not authorized |
      Skip — Record inactive | Skip — Cargo mismatch |
      Not a carrier | Error
    Rule (transparent, unlike the original's undisclosed extra check):
      authorised for-hire carrier whose cargo matches a selected type.
    """
    if rec.get("fetch_error"):
        return "Error", rec.get("error", "Fetch error"), False
    if not rec.get("found"):
        return "Not Found", "No SAFER record for this MC", False
    if rec.get("inactive"):
        return "Skip — Record inactive", "SAFER record is inactive", False
    auth = (rec.get("authority_status") or "").upper()
    if not auth.startswith("AUTHORIZED FOR"):
        return ("Skip — Not authorized",
                rec.get("authority_status") or "Not authorized", False)
    entity = (rec.get("entity_type") or "").upper()
    if "CARRIER" not in entity:
        return ("Not a carrier",
                "Entity is %s, not a carrier" % (rec.get("entity_type") or "—"), False)
    cats = rec.get("cargo_categories") or []
    if not cats:
        return "Skip — Cargo mismatch", "No freight cargo listed", False
    if not set(cats) & set(selected_cargo):
        return ("Skip — Cargo mismatch",
                "Cargo %s does not match selected types"
                % ", ".join(cats), False)
    return "Qualified", "", True


# --- FMCSA MCMIS Company Census (owner / officer name) --------------------
# The SAFER snapshot does not publish an owner name, but the public MCMIS
# Company Census File on data.transportation.gov does: fields
# company_officer_1 / company_officer_2, looked up by USDOT number.
# Used ONLY for the public carrier-search detail page — never during scans
# (one extra request per check would slow scans and hit Socrata limits).
# Socrata throttles anonymous requests (HTTP 429), so any failure just
# means "no owner shown". Set ROAD_SOCRATA_APP_TOKEN (free, from
# data.transportation.gov) to raise the limit.
CENSUS_URL = "https://data.transportation.gov/resource/az4n-8mr2.json"
_OFFICER_CACHE = {}


def fetch_company_officer(dot_number):
    """Owner/officer name for a USDOT number from the MCMIS census file.
    Returns the name string, or None when unknown/unavailable."""
    dot = "".join(ch for ch in str(dot_number or "") if ch.isdigit())
    if not dot:
        return None
    if dot in _OFFICER_CACHE:
        return _OFFICER_CACHE[dot]
    name = None
    try:
        headers = {"Accept": "application/json"}
        token = os.environ.get("ROAD_SOCRATA_APP_TOKEN", "").strip()
        if token:
            headers["X-App-Token"] = token
        # Hard deadline: a stalled Census connect/TLS handshake killed
        # the gunicorn worker the same way a stalled SAFER fetch did
        # (Render logs 2026-11-21, 10:26 UTC). Failure just means
        # "no owner shown" — never a hang.
        r, _err, _timed_out = _request_with_deadline(
            lambda: _http_get(CENSUS_URL, params={
                "dot_number": dot,
                "$select": "company_officer_1,company_officer_2",
                "$limit": "1",
            }, headers=headers,
              timeout=(CENSUS_CONNECT_TIMEOUT, CENSUS_READ_TIMEOUT)),
            deadline=CENSUS_HARD_DEADLINE)
        if r is not None and r.status_code == 200:
            rows = r.json()
            if rows:
                row = rows[0]
                name = (row.get("company_officer_1") or "").strip() or \
                       (row.get("company_officer_2") or "").strip() or None
    except Exception:
        name = None
    # L5: bound the cache (max 1,000 DOTs, oldest evicted) so it cannot
    # grow without limit over the life of the process.
    if len(_OFFICER_CACHE) >= 1000:
        _OFFICER_CACHE.pop(next(iter(_OFFICER_CACHE)))
    _OFFICER_CACHE[dot] = name
    return name


# --- FMCSA SMS roadside inspections (detail page only) --------------------
# The SAFER snapshot carries no inspection data. The public FMCSA SMS site
# (ai.fmcsa.dot.gov) publishes each carrier's recent roadside inspections
# as plain HTML pages — no API, no key. The artifact copy of this site
# fetches the same pages; Flask mirrors it for the public carrier-search
# detail page ONLY — never during scans (one detail view would cost up to
# 6 extra SMS requests). Any failure just means "no inspections box".
# Verified live 2026-11-22 against USDOT 4218222 (HOUSER'S HAULING LLC):
# the inspection-list page and an event detail page both returned 200 in
# under 1 s; the captured HTML is the fixture for the regression tests
# (roadxsolution-mcsearch-tests/fixtures/sms_inspection_*.html).
# NOTE: USDOT 45449115 (LUMU GROUP CORP) was Qualified in the user's
# screenshots (03:01 PKT) but by 03:19 PKT SAFER returns an inactive empty
# stub by MC (180640) and Not Found by USDOT, so SMS returns None for it;
# its values in tests come from the screenshot, not a live fetch.
SMS_BASE = "https://ai.fmcsa.dot.gov"
SMS_LIST_URL = (SMS_BASE + "/SMS/Carrier/{dot}/BASIC/VehicleMaint"
                "/Inspections/All/InspDateDESC/1.aspx")
SMS_EVENT_URL = SMS_BASE + "/SMS/Event/Inspection/{event}.aspx"
SMS_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
SMS_LIST_DEADLINE = 8     # hard seconds for the inspection-list page
SMS_DETAIL_DEADLINE = 5   # hard seconds per inspection detail page
SMS_DETAIL_BUDGET = 8     # hard seconds for all detail fetches together
SMS_MAX_ROWS = 12         # inspection-list rows parsed (artifact cap)
SMS_MAX_DETAILS = 5       # detail pages fetched (artifact cap)
SMS_RETRY_DELAY = 0.6     # one retry, like the artifact, on an empty list
SMS_MAX_VEHICLES = 4      # detail vehicles shown (artifact cap)
SMS_MAX_TYPES = 4         # vehicle-type rows shown (artifact cap)
# FMCSA SMS truncates vehicle makes to 10 characters in its vehicle
# table ("FREIGHTLIN", "UNPUBLISHE"), so the detail page used to show
# cut-off names. Expand the known truncations back to the full make —
# each is the unambiguous 10-char prefix of one make, and the VIN's
# WMI agrees (e.g. 1FU… is a Freightliner). Anything not in this map
# is shown exactly as SMS returns it, wrapped (see .insp-vehicle).
_SMS_MAKE_FULL = {
    "FREIGHTLIN": "FREIGHTLINER",
    "UNPUBLISHE": "UNPUBLISHED",
    "INTERNATI": "INTERNATIONAL",
}
INSPECTIONS_CACHE_TTL = 3600  # successful lookups
INSPECTIONS_FAIL_TTL = 300    # failed lookups (retry soon)
_INSPECTIONS_CACHE = {}   # dot -> (fetched_at_monotonic, data-or-None)

# VIN model-year code (10th character). Commercial trucks on the road now
# use the 2010-2030 cycle for letters and 2001-2009 for digits; K = 2019
# (confirmed against the artifact's LUMU example: 2019 FRHT).
_VIN_YEAR_LETTERS = {
    "A": 2010, "B": 2011, "C": 2012, "D": 2013, "E": 2014, "F": 2015,
    "G": 2016, "H": 2017, "J": 2018, "K": 2019, "L": 2020, "M": 2021,
    "N": 2022, "P": 2023, "R": 2024, "S": 2025, "T": 2026, "V": 2027,
    "W": 2028, "X": 2029, "Y": 2030,
}


def vin_model_year(vin):
    """Model year from a 17-char VIN's 10th character, or None."""
    v = (vin or "").strip().upper()
    if len(v) < 10:
        return None
    ch = v[9]
    if ch.isdigit():
        return 2000 + int(ch) if ch != "0" else None
    return _VIN_YEAR_LETTERS.get(ch)


def _parse_inspection_list(html):
    """Parse the SMS inspection-list page.

    Returns [{date, report, state, plate, plate_state, vehicle_type,
    event_id}] newest first (max SMS_MAX_ROWS), [] when the table is
    there but has no rows, or None when the page is not a recognisable
    inspection list at all (a markup change degrades to "no box"
    instead of "no inspections").
    """
    soup = BeautifulSoup(html or "", "html.parser")
    table = soup.find("table", id="inspectionTable")
    if table is None:
        return None
    rows = []
    body = table.find("tbody", class_="dataBody") or table
    for tr in body.find_all("tr", class_="inspection"):
        cells = tr.find_all("td")
        if len(cells) < 6:
            continue
        date = cells[0].get_text(" ", strip=True)
        if not re.match(r"^\d{1,2}/\d{1,2}/\d{4}$", date):
            continue
        event_id = None
        link = cells[1].find("a", href=True)
        if link:
            m = re.search(r"/SMS/Event/Inspection/(\d+)\.aspx", link["href"])
            if m:
                event_id = m.group(1)
        rows.append({
            "date": date,
            "report": cells[1].get_text(" ", strip=True),
            "state": cells[2].get_text(" ", strip=True),
            "plate": cells[3].get_text(" ", strip=True),
            "plate_state": cells[4].get_text(" ", strip=True),
            "vehicle_type": cells[5].get_text(" ", strip=True),
            "event_id": event_id,
        })
        if len(rows) >= SMS_MAX_ROWS:
            break
    return rows


def _parse_inspection_event(html):
    """Parse one SMS inspection detail page into its vehicles.

    Returns [{unit, type, make, plate_state, plate, vin, year}] from the
    #vehicleTable, or [] when the table is absent/unparseable.
    """
    soup = BeautifulSoup(html or "", "html.parser")
    table = soup.find("table", id="vehicleTable")
    if table is None:
        return []
    vehicles = []
    body = table.find("tbody") or table
    for tr in body.find_all("tr"):
        cells = tr.find_all("td")
        if len(cells) < 6:
            continue
        vin = cells[5].get_text(" ", strip=True)
        make = cells[2].get_text(" ", strip=True)
        vehicles.append({
            "unit": cells[0].get_text(" ", strip=True),
            "type": cells[1].get_text(" ", strip=True),
            "make": _SMS_MAKE_FULL.get(make, make),
            "plate_state": cells[3].get_text(" ", strip=True),
            "plate": cells[4].get_text(" ", strip=True),
            "vin": vin,
            "year": vin_model_year(vin),
        })
    return vehicles


def _sms_get(url, deadline):
    """One SMS GET with a hard deadline. Returns (status, text)."""
    r, _err, _timed_out = _request_with_deadline(
        lambda: _http_get(url, headers=SMS_HEADERS,
                             timeout=(5, deadline)),
        deadline=deadline)
    if r is None:
        return None, None
    return r.status_code, r.text


def fetch_inspections(dot_number):
    """Roadside inspections for a USDOT from FMCSA SMS (detail page only).

    Returns {"total": n, "types": [(vehicle_type, count), ...] sorted by
    count desc then name, "vehicles": [{type, make, year, ...}] deduped by
    type|make|year} — or None when SMS cannot be reached or parsed (the
    detail page then simply shows no inspections box).
    """
    dot = "".join(ch for ch in str(dot_number or "") if ch.isdigit())
    if not dot:
        return None
    now = time.monotonic()
    hit = _INSPECTIONS_CACHE.get(dot)
    if hit is not None:
        fetched_at, data = hit
        ttl = INSPECTIONS_CACHE_TTL if data is not None else INSPECTIONS_FAIL_TTL
        if now - fetched_at < ttl:
            return data
    data = _fetch_inspections_live(dot)
    if len(_INSPECTIONS_CACHE) >= 1000:
        _INSPECTIONS_CACHE.pop(next(iter(_INSPECTIONS_CACHE)))
    _INSPECTIONS_CACHE[dot] = (now, data)
    return data


def _fetch_inspections_live(dot):
    status, html = _sms_get(SMS_LIST_URL.format(dot=dot), SMS_LIST_DEADLINE)
    rows = _parse_inspection_list(html) if status == 200 and html else None
    if not rows:
        # One retry, like the artifact: SMS sometimes answers empty first.
        time.sleep(SMS_RETRY_DELAY)
        status, html = _sms_get(SMS_LIST_URL.format(dot=dot), SMS_LIST_DEADLINE)
        rows = _parse_inspection_list(html) if status == 200 and html else None
    if rows is None:
        return None
    # Vehicle-type counts come from the list rows (all of them).
    counts = {}
    for row in rows:
        t = row["vehicle_type"]
        if t:
            counts[t] = counts.get(t, 0) + 1
    types = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    # Detail vehicles (make + VIN year) from the first few inspections,
    # fetched in parallel so one slow page cannot stall the detail view.
    vehicles = []
    seen = set()
    event_ids = [r["event_id"] for r in rows[:SMS_MAX_DETAILS] if r["event_id"]]
    if event_ids:
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(event_ids))
        try:
            futs = {eid: pool.submit(
                _sms_get, SMS_EVENT_URL.format(event=eid),
                SMS_DETAIL_DEADLINE) for eid in event_ids}
            done, _pending = concurrent.futures.wait(
                list(futs.values()), timeout=SMS_DETAIL_BUDGET)
            for eid in event_ids:
                if len(vehicles) >= SMS_MAX_VEHICLES:
                    break
                fut = futs[eid]
                if fut not in done:
                    continue
                try:
                    st, page = fut.result()
                except Exception:
                    continue
                if st != 200 or not page:
                    continue
                for v in _parse_inspection_event(page):
                    key = (v["type"], v["make"], v["year"])
                    if key in seen:
                        continue
                    seen.add(key)
                    vehicles.append(v)
                    if len(vehicles) >= SMS_MAX_VEHICLES:
                        break
        finally:
            pool.shutdown(wait=False)
    return {"total": len(rows), "types": types, "vehicles": vehicles}


def check_mc(mc_number, selected_cargo=("general", "fresh", "reefer"), delay=DELAY,
             direct_first=False, use_cache=True):
    """Fetch + classify one MC. Returns the record dict with status/note/qualified.
    direct_first=True: direct connection first (single searches).
    use_cache=False: always fetch live (scans — never cached)."""
    rec, _err = fetch_snapshot(mc_number, param="MC_MX", delay=delay,
                               direct_first=direct_first, use_cache=use_cache)
    status, note, qualified = classify(rec, selected_cargo)
    rec["status"] = status
    rec["note"] = note
    rec["qualified"] = qualified
    return rec


def check_usdot(usdot, selected_cargo=("general", "fresh", "reefer"), delay=DELAY,
                direct_first=False, use_cache=True):
    """Fetch + classify one USDOT (Motus-style input).
    direct_first=True: direct connection first (single searches).
    use_cache=False: always fetch live (scans — never cached)."""
    rec, _err = fetch_snapshot(usdot, param="USDOT", delay=delay,
                               direct_first=direct_first, use_cache=use_cache)
    status, note, qualified = classify(rec, selected_cargo)
    rec["status"] = status
    rec["note"] = note
    rec["qualified"] = qualified
    return rec


def parse_name_matches(html, limit=50):
    """Parse a SAFER 'Select Company' page into match dicts.

    Each match row links to the carrier snapshot by USDOT:
    query.asp?...&query_param=USDOT&query_string=<usdot>.
    Returns [{"name", "location", "usdot"}] in SAFER's order,
    de-duplicated by USDOT (the same carrier can appear twice,
    once under its legal name and once under a DBA).
    """
    soup = BeautifulSoup(html, "html.parser")
    matches = []
    seen = set()
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if "query_param=USDOT" not in href:
            continue
        m = re.search(r"query_string=(\d+)", href)
        if not m:
            continue
        usdot = m.group(1)
        if usdot in seen:
            continue
        seen.add(usdot)
        name = _clean(a.get_text(" ", strip=True))
        location = ""
        tr = a.find_parent("tr")
        if tr is not None:
            td = tr.find("td")
            if td is not None:
                location = _clean(td.get_text(" ", strip=True))
        matches.append({"name": name, "location": location, "usdot": usdot})
        if len(matches) >= limit:
            break
    return matches


def search_by_name(name, limit=50, direct_first=False):
    """Search SAFER by company name (keyword search).

    SAFER redirects NAME searches to keywordx.asp, which lists
    'Possible Keyword Matches' — name + location per carrier, each
    linking to its snapshot by USDOT. (LEGAL_NAME is NOT a valid
    query_param — SAFER treats it as an MC/MX number search and
    returns 'RECORD NOT FOUND'.)

    Returns (matches, error_or_None). Same egress order / cooldown
    rules as fetch_snapshot: single searches direct first, then
    proxies + relays; a 403/429 cools that egress down and rotates.
    """
    params = {
        "searchtype": "ANY",
        "query_type": "queryCarrierSnapshot",
        "query_param": "NAME",
        "query_string": name,
    }
    attempts, extend = _attempt_plan(direct_first)
    if not attempts:
        return [], ("HTTP 403 from SAFER (all egress IPs are cooling "
                    "down after rate-limiting; retry after the cooldown)")

    last_err = None
    started = time.time()
    attempt = 0
    while attempt < len(attempts):
        kind, value = attempts[attempt]
        attempt += 1
        remaining = SAFER_TOTAL_BUDGET - (time.time() - started)
        if remaining <= 0:
            break
        resp, err, timed_out = _request_with_deadline(
            lambda _k=kind, _v=value: _egress_request(_k, _v, params),
            deadline=min(SAFER_ATTEMPT_DEADLINE, remaining))
        if timed_out:
            last_err = "Fetch timed out (connection stalled)"
            if kind == "proxy" and not direct_first:
                attempts = attempts[:attempt] + [
                    a for a in attempts[attempt:] if a[0] != "proxy"]
        elif err is not None:
            last_err = "Fetch error: %s" % err
        elif resp.status_code in (403, 429):
            last_err = "HTTP %s from SAFER" % resp.status_code
            _cooldown_trip(_egress_key(kind, value))
            extend()
            if attempt < len(attempts):
                continue
            _log.warning("SAFER name search failed for %r: %s",
                         name, last_err)
            return [], last_err
        elif resp.status_code == 503 or resp.status_code >= 500:
            last_err = "HTTP %s from SAFER" % resp.status_code
            extend()
            if attempt < len(attempts):
                wait = BACKOFF[min(attempt - 1, len(BACKOFF) - 1)]
                remaining = SAFER_TOTAL_BUDGET - (time.time() - started)
                if remaining <= 0:
                    break
                time.sleep(min(wait, remaining))
                continue
            _log.warning("SAFER name search failed for %r: %s",
                         name, last_err)
            return [], last_err
        else:
            try:
                resp.raise_for_status()
            except requests.RequestException as exc:
                last_err = "Fetch error: %s" % exc
            else:
                _cooldown_reset(_egress_key(kind, value))
                return parse_name_matches(resp.text, limit), None
        extend()
    _log.warning("SAFER name search failed for %r: %s",
                 name, last_err or "Fetch error")
    return [], last_err or "Fetch error"
