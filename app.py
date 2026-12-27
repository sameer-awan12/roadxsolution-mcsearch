"""RoadxSolution-mcsearch. Standalone Flask app.

A dispatcher MC-verification workspace: scan FMCSA MC ranges live against
SAFER, keep qualified carriers, Motus USDOT checks, notes, pickup lines,
reports and admin user management. Deployable on Render's free tier.
"""
import concurrent.futures
from collections import deque
import heapq
import csv
import html
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import smtplib
import sqlite3
import string
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import (
    Flask, request, session, redirect, url_for, render_template,
    jsonify, Response, abort, flash,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

# pyotp is in requirements.txt. Guard the import so a stale environment
# without it still boots. The 2FA routes refuse with a clear message
# instead of crashing the whole app.
try:
    import pyotp
except ImportError:  # pragma: no cover - missing dependency
    pyotp = None

# cryptography is in requirements.txt for TOTP-secret encryption at rest
# (see _totp_fernet). Guard the import like pyotp so a stale environment
# without it still boots. Secrets then fall back to plaintext storage
# with a loud startup warning instead of crashing the whole app.
try:
    from cryptography.fernet import Fernet
except ImportError:  # pragma: no cover - missing dependency
    Fernet = None

import db as store
from safer import (check_mc, check_usdot, search_by_name,
                   fetch_company_officer, fetch_inspections,
                   cooldown_remaining, census_prefilter_enabled,
                   census_batch_size, fetch_census_batch,
                   census_skip_record, census_provisional_record,
                   census_parallel_batches, fetch_census_by_dot,
                   census_row_mc_numbers)
from commodity import (COMMODITIES, EQUIPMENT_COMMODITIES, commodity_names,
                        equipment_label, expected_trucks,
                        carrier_matches_commodity,
                        filter_carriers_by_commodity)
from pickup_lines import (PICKUP_LINES, CATEGORIES, CATEGORY_GROUPS,
                          lines_for)

app = Flask(__name__)
# H4: no hardcoded fallback key. Audit fix 3. If SECRET_KEY is unset,
# refuse to start in production: with 2 gunicorn workers a random key
# per process would sign sessions differently, and ~half of all
# CSRF-protected POSTs would 403 nondeterministically. Production is
# RENDER set, or ALLOW_INSECURE_DEV not explicitly "1". Local dev
# (no RENDER + ALLOW_INSECURE_DEV=1) may keep a generated key.
_secret = os.environ.get("SECRET_KEY")
if not _secret:
    _is_production = bool(os.environ.get("RENDER")) or \
        os.environ.get("ALLOW_INSECURE_DEV") != "1"
    if _is_production:
        raise SystemExit(
            "Refusing to start: SECRET_KEY is not set. Set it in production"
            " (Render generates one via render.yaml). Without it, each"
            " worker signs sessions with a different key and logins and"
            " form submissions fail at random.")
    _secret = secrets.token_hex(32)
    print("WARNING: SECRET_KEY is not set. Generated a random key for this"
          " process only. Set SECRET_KEY in production.", flush=True)
app.secret_key = _secret
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Secure by default (Render serves HTTPS). Set SESSION_COOKIE_SECURE=0 only
# for plain-HTTP local testing.
app.config["SESSION_COOKIE_SECURE"] = \
    os.environ.get("SESSION_COOKIE_SECURE", "1") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)
# M7: reject oversized request bodies outright.
# L7 (2026-12-10): lowered 10 MB -> 2 MB. Every upload this app
# accepts is a small form/JSON body (notes, settings, scan params);
# nothing legitimate needs more, and a smaller cap bounds abuse.
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
# M8: client IP behind Render's edge. Read this before touching it.
#
# The request path on Render is: client -> Cloudflare -> Render proxy
# -> this app. Every proxy APPENDS to X-Forwarded-For without stripping
# what the client sent, so by the time a request reaches us the header
# looks like "<anything the client wrote>, <client>, <cloudflare>,
# <render>" (verified live against Render by third-party header-echo
# services; Render's own docs confirm all inbound traffic passes
# through Cloudflare and then Render's load balancers). Two consequences:
#
# 1. ProxyFix(x_for=1) does NOT give the real client IP. Werkzeug takes
#    the LAST X-Forwarded-For entry, which is a Render internal IP (or a
#    Cloudflare edge IP). An address shared by many users, not the
#    client. With x_for=1, the login/search/bulk rate limits (keyed on
#    request.remote_addr) were effectively shared buckets: one abusive
#    user could 429 everyone behind the same edge IP, and every
#    login_events.ip was a proxy IP. Counting more hops (x_for=2 or 3)
#    was NOT used as the fix: the hop count is not stable (independent
#    live observations show both two- and three-entry chains), and
#    over-counting is worse than under-counting. If the chain were ever
#    shorter than x_for, values[-x_for] would land on an
#    attacker-controlled entry and any visitor could spoof any IP and
#    bypass the per-IP rate limits entirely.
# 2. The client IP therefore comes from CF-Connecting-IP (fallback
#    True-Client-IP), set by Cloudflare to the real client IP. A forged
#    CF-Connecting-IP never reaches us. Cloudflare rejects it with 403
#  . And a forged True-Client-IP is overwritten with the real client
#    IP. _CloudflareClientIpMiddleware below applies this ONLY when the
#    RENDER env var is set (Render sets it for every web service):
#    without Render in front there is no Cloudflare, a client COULD
#    forge these headers, and the socket peer is the only trustworthy
#    value. So locally, or if the app were ever run directly exposed,
#    the headers are ignored entirely and remote_addr stays the socket
#    peer. If the app is ever moved off Render, this middleware must be
#    revisited for whatever sits in front of it then.
#
# ProxyFix stays for the scheme (x_proto=1 takes the last
# X-Forwarded-Proto value, the Render edge's view of the client-facing
# protocol, https) and as the remote_addr fallback when the Cloudflare
# headers are absent. ORDER MATTERS: the Cloudflare middleware must be
# applied FIRST in code (innermost), so it runs AFTER ProxyFix and its
# CF-Connecting-IP value is the one Flask finally sees. Wrapped the
# other way round, ProxyFix would overwrite REMOTE_ADDR with the last
# X-Forwarded-For entry (a Render internal IP) and the middleware
# would silently do nothing on real traffic (caught by the regression
# test in test_totp_encryption.py).
# request.is_secure (no _external URLs are generated. Password reset is
# code-based, not link-based), so a wrong scheme would be cosmetic.
class _CloudflareClientIpMiddleware:
    """On Render, set REMOTE_ADDR from CF-Connecting-IP (fallback
    True-Client-IP). See the M8 comment above for why X-Forwarded-For
    is not used for the client IP, and why this only runs on Render."""

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        if os.environ.get("RENDER"):
            ip = (environ.get("HTTP_CF_CONNECTING_IP")
                  or environ.get("HTTP_TRUE_CLIENT_IP") or "").strip()
            if ip:
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    ip = ""
            if ip:
                environ["REMOTE_ADDR"] = ip
        return self.app(environ, start_response)


app.wsgi_app = _CloudflareClientIpMiddleware(app.wsgi_app)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

store.init_db()

# ---------------------------------------------------------------- helpers

def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def now_time():
    return datetime.now().strftime("%H:%M:%S")


# ---------------------------------------------------------------- demo trials
# A new signup gets a 7-day full trial (plan 'Demo'). Only the admin can
# give Lifetime access. Since the owner-set access durations (Zack
# 2026-11-21), WHEN access ends lives in users.access_expires_at. One
# field for every time-limited plan (Demo 7 days, 1 month, 6 months,
# 1 year, custom N months); NULL = Lifetime, never expires. The timer
# starts the moment the owner picks the duration. Timestamps are naive
# local time, same as now_str().
DEMO_TRIAL_DAYS = 7
DEMO_EXPIRED_MESSAGE = ("Your 7-day demo has ended. $5/month to continue. "
                        "Contact the owner on WhatsApp or by email using the icons below.")
DEMO_CLOSED_MESSAGE = ("Your 7-day demo has ended and your account has been "
                       "closed. Contact the owner for $5/month access. "
                       "Please contact the owner on WhatsApp or by email using the icons below.")
DEMO_BLOCKED_MESSAGE = ("Your demo has ended. $5/month to continue. "
                        "Contact the owner on WhatsApp or by email using the icons below.")
# Same $5/month billing + owner contact, for a time-limited plan that is
# not the Demo trial (1 month / 6 months / 1 year / custom): the wording
# says "your access" instead of "your 7-day demo", because the demo
# wording would be wrong for those users.
ACCESS_EXPIRED_MESSAGE = ("Your access has ended. $5/month to continue. "
                          "Contact the owner on WhatsApp or by email using the icons below.")
ACCESS_CLOSED_MESSAGE = ("Your access has ended and your account has been "
                         "closed. Contact the owner for $5/month access. "
                         "Please contact the owner on WhatsApp or by email using the icons below.")
# Owner-set access durations (Admin page popup): choice -> days from the
# moment the owner picks it. A month is 30 days, so custom 1.5 months
# is 45 days. Custom durations are capped at 120 months in the route.
ACCESS_DURATIONS = {"demo": 7, "1month": 30, "6months": 180,
                    "1year": 365}
ACCESS_PLAN_LABELS = {"demo": "Demo", "1month": "1 month",
                      "6months": "6 months", "1year": "1 year",
                      "lifetime": "Lifetime", "custom": "Custom"}
# Owner block (Zack 2026-11-21): the admin can end any user's access.
# Separate from the closed-Demo blocklist above. Different message,
# different list, and a blocked user keeps their data and plan.
BLOCKED_MESSAGE = ("Your access has been blocked by the owner. Contact "
                   "the owner on WhatsApp or by email using the icons below.")
DEMO_SCAN_LIMIT = 10000
DEMO_SCAN_LIMIT_MESSAGE = ("Demo allows at most 10,000 MC numbers per scan;"
                           " ask the owner for Lifetime for larger scans.")
# H2 (2026-12-10): Demo daily scan quotas. A Demo account can burn at
# most 10,000 MCs and 500 Motus USDOTs per calendar day in total, across
# all its scans/runs. Lifetime/admin have no daily quota. The counts come
# from the scans/motus_runs rows started today (sum of `total`), so a
# resume costs nothing extra. Its MCs were counted when it started.
DEMO_DAILY_SCAN_MC = 10000
DEMO_DAILY_SCAN_MC_MESSAGE = ("Demo allows at most 10,000 MC numbers per day;"
                              " ask the owner for Lifetime for larger scans.")
DEMO_DAILY_MOTUS = 500
DEMO_DAILY_MOTUS_MESSAGE = ("Demo allows at most 500 USDOTs per day in Motus;"
                            " ask the owner for Lifetime for larger runs.")
# H2 (2026-12-10): admin-issued invite code for public signup. Active
# only when ROAD_SIGNUP_INVITE_CODE is set in the Render dashboard. # the admin creates the code and shares it with the person (same
# out-of-band pattern as the admin-generated demo password). When unset,
# signup stays open but the Demo daily quotas above still bound abuse.
# CAPTCHA was NOT added: it needs a third-party site/secret key pair
# (reCAPTCHA/hCaptcha) that only Zack can create. Blocked pending that
# key. The invite code + quotas are the implemented gate instead.


# Timing-oracle guard for login: check_password_hash runs even when no
# user row exists, against this fixed dummy hash, so an unknown
# identifier does not answer measurably faster than a known one.
_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_hex(16))


def _demo_scan_too_big(user, start_mc, end_mc):
    """True when a Demo user tries to scan more than DEMO_SCAN_LIMIT MCs.

    Owner (admin) and Lifetime accounts have no limit. Enforced at the
    scan start API endpoints. The only ways run_scan is launched.
    """
    if user["is_admin"] or user["plan"] != "Demo":
        return False
    return end_mc - start_mc + 1 > DEMO_SCAN_LIMIT


def _invite_required():
    """True when an admin-issued invite code gates public signup."""
    return bool((os.environ.get("ROAD_SIGNUP_INVITE_CODE") or "").strip())


def _invite_valid(submitted):
    """Constant-time check of a submitted invite code (empty code is
    never valid, and no code is valid when the gate is off)."""
    expected = (os.environ.get("ROAD_SIGNUP_INVITE_CODE") or "").strip()
    if not expected:
        return False
    return hmac.compare_digest(str(submitted or ""), expected)


def _contact_form_endpoint():
    """Formspree endpoint for the public contact form.

    The live form is "RoadxSolutions MC Search Contact" on Zack's
    Formspree account, sending to roadxsolutions@gmail.com.
    ROAD_CONTACT_FORM_ENDPOINT on Render can override it. Only a
    real Formspree endpoint is accepted, anything else falls back
    to the live form instead of posting visitor details elsewhere.
    """
    endpoint = (os.environ.get("ROAD_CONTACT_FORM_ENDPOINT")
                or "").strip()
    if re.fullmatch(r"https://formspree\.io/f/[A-Za-z0-9_-]+", endpoint):
        return endpoint
    return "https://formspree.io/f/xoewybap"


def _demo_daily_scan_used(user_id):
    """MCs a Demo user has started scanning today (sum of `total` on
    scans whose started_at is today, local server date)."""
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(total), 0) FROM scans WHERE user_id=?"
            " AND substr(started_at, 1, 10)=?",
            (user_id, now_str()[:10])).fetchone()
        return row[0] or 0
    finally:
        conn.close()


def _demo_daily_motus_used(user_id):
    """USDOTs a Demo user has started in Motus runs today."""
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(total), 0) FROM motus_runs WHERE user_id=?"
            " AND substr(created_at, 1, 10)=?",
            (user_id, now_str()[:10])).fetchone()
        return row[0] or 0
    finally:
        conn.close()


def _csv_safe(value):
    """L4 (2026-12-10): CSV formula-injection guard. A cell whose text
    starts (after whitespace) with = + - or @ is prefixed with a single
    quote so Excel/Sheets treat it as text, never as a formula."""
    text = "" if value is None else str(value)
    if text.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _user_rate_limited(user_id, name, limit, window):
    """L7: per-user rate limit for an authenticated action, sharing the
    SQLite-backed _rate_limited helper (same counters as login/scan)."""
    return _rate_limited((name, user_id), limit, window)


def _totp_pending_set(user_id, secret):
    """L2 (2026-12-10): hold an unconfirmed TOTP secret server-side in
    the totp_pending_secrets row (keyed by user id, 10-minute life),
    encrypted with _totp_store_secret when ROAD_TOTP_KEY is set. The
    secret is NEVER put in the session cookie again."""
    conn = store.connect()
    try:
        conn.execute(
            "INSERT INTO totp_pending_secrets (user_id, secret, created_at,"
            " shown) VALUES (?,?,?,0)"
            " ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret,"
            " created_at=excluded.created_at, shown=0",
            (user_id, _totp_store_secret(secret), now_str()))
        conn.commit()
    finally:
        conn.close()


def _totp_pending_get(user_id):
    """(secret, shown) for a pending TOTP setup, or (None, False) when
    there is none or it expired (10 minutes). Expired rows are deleted."""
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT * FROM totp_pending_secrets WHERE user_id=?",
            (user_id,)).fetchone()
        if not row:
            return (None, False)
        try:
            created = datetime.strptime(row["created_at"],
                                        "%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError):
            created = None
        if created is None or (datetime.now() - created).total_seconds() > 600:
            conn.execute("DELETE FROM totp_pending_secrets WHERE user_id=?",
                         (user_id,))
            conn.commit()
            return (None, False)
        return (_totp_resolve_secret(row["secret"]), bool(row["shown"]))
    finally:
        conn.close()


def _totp_pending_mark_shown(user_id):
    """Mark the pending secret as shown once. Later Admin page loads
    mask it instead of displaying it again."""
    conn = store.connect()
    try:
        conn.execute("UPDATE totp_pending_secrets SET shown=1 WHERE user_id=?",
                     (user_id,))
        conn.commit()
    finally:
        conn.close()


def _totp_pending_clear(user_id):
    conn = store.connect()
    try:
        conn.execute("DELETE FROM totp_pending_secrets WHERE user_id=?",
                     (user_id,))
        conn.commit()
    finally:
        conn.close()


def _access_expiry(user):
    """The datetime a user's access ends, or None (never expires).

    Reads users.access_expires_at. The single source of truth. One
    safety net for rows written before that column existed: a Demo
    user with no expiry falls back to created_at + 7 days, which is
    exactly what the init_db backfill writes, so the fallback can
    never disagree with the stored field."""
    try:
        raw = user["access_expires_at"]
    except (KeyError, TypeError, IndexError):
        raw = None
    if raw:
        try:
            return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError):
            return None
    try:
        if user["plan"] == "Demo":
            created = datetime.strptime(user["created_at"],
                                        "%Y-%m-%d %H:%M:%S")
            return created + timedelta(days=DEMO_TRIAL_DAYS)
    except (KeyError, TypeError, IndexError, ValueError):
        return None
    return None


def _format_access_end(dt):
    """'21 Dec 2026'. The human date shown for an access end."""
    return dt.strftime("%d %b %Y") if dt else None


def _future_str(days):
    """now + N days, as a '%Y-%m-%d %H:%M:%S' timestamp string."""
    return (datetime.now() + timedelta(days=days)).strftime(
        "%Y-%m-%d %H:%M:%S")


def _demo_status(user):
    """(expired, days_left) for a time-limited account.

    Lifetime users and the admin never expire: (False, None). The
    expiry comes from access_expires_at for every plan. Demo (7
    days), 1 month, 6 months, 1 year, custom. days_left is the whole
    days remaining, rounded up, so the last day still reads as 1 day
    left. Kept the old name because every call site (login, scan
    guards, banners, background threads) already uses it."""
    try:
        is_admin = user["is_admin"]
        plan = user["plan"]
    except (KeyError, TypeError, IndexError):
        return (False, None)
    if is_admin or plan == "Lifetime":
        return (False, None)
    expiry = _access_expiry(user)
    if expiry is None:
        return (False, None)
    remaining = expiry - datetime.now()
    if remaining.total_seconds() <= 0:
        return (True, 0)
    days_left = remaining.days + (1 if remaining.seconds else 0)
    return (False, days_left)


def _expiry_message(user):
    """The 'your access ended, $5/month' message for this user's plan:
    the Demo wording for Demo users, the generic access wording for
    every other time-limited plan."""
    try:
        if user["plan"] == "Demo":
            return DEMO_EXPIRED_MESSAGE
    except (KeyError, TypeError, IndexError):
        pass
    return ACCESS_EXPIRED_MESSAGE


def _expiry_closed_message(user):
    """The 'account has been closed' message for this user's plan.     Demo wording for Demo users, generic access wording otherwise."""
    try:
        if user["plan"] == "Demo":
            return DEMO_CLOSED_MESSAGE
    except (KeyError, TypeError, IndexError):
        pass
    return ACCESS_CLOSED_MESSAGE


def _is_blocked(user):
    """True when the owner's block flag is set on this user row."""
    try:
        return bool(user["blocked"])
    except (KeyError, TypeError, IndexError):
        return False


def _demo_expired_for(user_id):
    """Re-read a user from the DB and say whether their access has
    expired. Used by background threads, which must stop mid-run when
    access ends."""
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT plan, created_at, access_expires_at, is_admin"
            " FROM users WHERE id=?",
            (user_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        return True
    expired, _ = _demo_status(dict(row))
    return expired


def _delete_user_data(conn, uid):
    """Delete one user's rows from every user-owned table, including
    the users row itself. Shared by self-service delete-account and
    the demo auto-close, so both wipe exactly the same tables."""
    for table in ("carriers", "scans", "scan_log", "check_history",
                  "error_mcs", "notes", "motus_runs", "login_events",
                  "password_resets", "settings"):
        conn.execute("DELETE FROM %s WHERE user_id=?" % table, (uid,))
    conn.execute("DELETE FROM users WHERE id=?", (uid,))


def _close_expired_demo(user):
    """Auto-close an account whose access has ended: blocklist the
    email (so it can never sign up again), delete its data and clear
    the session. Covers every time-limited plan. Demo, 1 month,
    6 months, 1 year, custom. Because _demo_status reads
    access_expires_at for all of them. Admin and Lifetime users are
    never closed. Returns True when an account was closed.
    Self-service delete does NOT blocklist. It calls
    _delete_user_data directly, never this function."""
    expired, _ = _demo_status(user)
    if not expired:
        return False
    conn = store.connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO closed_demos (email, user_id, closed_at)"
            " VALUES (?,?,?)",
            (user["email"].lower(), user["id"], now_str()))
        _delete_user_data(conn, user["id"])
        conn.commit()
    finally:
        conn.close()
    session.clear()
    return True


# ---------------------------------------------------------------- security

MIN_PASSWORD_LEN = 8
# Password strength (already enforced everywhere a password is set):
# signup, /reset, Settings change-password, admin set-password and
# admin create-user all require MIN_PASSWORD_LEN to 128 characters.
# The admin's own password comes from the ROAD_ADMIN_PASSWORD env var
# and is never checked or changed here.

DEMO_PASSWORD_LEN = 16


def _random_demo_password():
    """Cryptographically random demo password (letters + digits).

    Used when the admin creates a demo account without typing a
    password. Every demo account then gets its own password instead
    of sharing one known one. Only the hash is stored; the plaintext
    is shown to the admin once, right after creation."""
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet)
                     for _ in range(DEMO_PASSWORD_LEN))
        if (any(c.isalpha() for c in pw)
                and any(c.isdigit() for c in pw)):
            return pw


def _totp_enabled(user):
    """True when opt-in TOTP 2FA is enabled for this user (admin only).
    The secret lives in users.totp_secret; NULL means 2FA is off."""
    return bool(user and user["totp_secret"])


def _totp_verify(secret, code):
    """Verify a 6-digit TOTP code against a base32 secret. valid_window=1
    allows one 30 s step of clock skew either way. Returns False when
    pyotp is unavailable (fail closed) or the code is malformed."""
    if not pyotp or not secret:
        return False
    code = (code or "").strip()
    if len(code) != 6 or not code.isdigit():
        return False
    try:
        return bool(pyotp.TOTP(secret).verify(code, valid_window=1))
    except Exception:
        return False


# --- TOTP secret encryption at rest ---------------------------------------
# users.totp_secret used to hold the admin's TOTP secret as plaintext
# base32. It is now encrypted with Fernet (AES-128-CBC + HMAC-SHA256,
# from the `cryptography` package) under a key from the ROAD_TOTP_KEY
# environment variable. A base64 32-byte Fernet key. Generate one with
# `python -c "from cryptography.fernet import Fernet; print(
# Fernet.generate_key().decode())"` and set it in the Render dashboard
# (it is NOT in render.yaml: the key must never be committed). Encrypted
# values are stored with an "enc1:" prefix so they can be told apart
# from legacy plaintext values. The prefix also guarantees an encrypted
# value is never mistaken for a base32 secret: it contains lowercase
# letters and a colon, which base32 does not.
_TOTP_ENC_PREFIX = "enc1:"
_totp_fernet_cache = {}


def _totp_key_status():
    """(status, detail) for TOTP-secret encryption: "ok" when a valid
    Fernet key is configured, "missing" when ROAD_TOTP_KEY is unset,
    "invalid" when it is set but not a valid Fernet key, "no-lib" when
    the `cryptography` package is not installed."""
    if Fernet is None:
        return ("no-lib", "the 'cryptography' package is not installed")
    key = (os.environ.get("ROAD_TOTP_KEY") or "").strip()
    if not key:
        return ("missing", "ROAD_TOTP_KEY is not set")
    try:
        Fernet(key.encode())
    except Exception:
        return ("invalid", "ROAD_TOTP_KEY is not a valid Fernet key")
    return ("ok", "")


def _totp_fernet():
    """Fernet instance for ROAD_TOTP_KEY, or None when encryption is off
    (no key, invalid key, or no `cryptography` package). The result is
    cached per key value, so changing the env var mid-process (tests do
    this) takes effect on the next call."""
    if Fernet is None:
        return None
    key = (os.environ.get("ROAD_TOTP_KEY") or "").strip()
    if key not in _totp_fernet_cache:
        try:
            _totp_fernet_cache[key] = Fernet(key.encode())
        except Exception:
            _totp_fernet_cache[key] = None
    return _totp_fernet_cache[key]


def _totp_encryption_on():
    """True when newly stored TOTP secrets will be encrypted."""
    return _totp_fernet() is not None


def _totp_store_secret(plaintext):
    """Encode a plaintext base32 secret for storage: "enc1:" + Fernet
    ciphertext when encryption is configured, else the plaintext itself
    (legacy fallback. See the startup warning below)."""
    f = _totp_fernet()
    if f is None:
        return plaintext
    return _TOTP_ENC_PREFIX + f.encrypt(plaintext.encode()).decode()


def _totp_resolve_secret(stored):
    """Return the plaintext base32 secret for a stored totp_secret
    value, or None when it cannot be recovered. Encrypted values are
    decrypted; legacy plaintext values are returned as-is; undecryptable
    values (wrong key, tampered ciphertext) fail closed (None) instead
    of crashing. The login is refused rather than the app erroring."""
    if not stored:
        return None
    if stored.startswith(_TOTP_ENC_PREFIX):
        f = _totp_fernet()
        if f is None:
            return None
        try:
            return f.decrypt(stored[len(_TOTP_ENC_PREFIX):].encode()).decode()
        except Exception:
            return None
    return stored


def _totp_is_encrypted(stored):
    return bool(stored) and stored.startswith(_TOTP_ENC_PREFIX)


def _totp_verify_stored(stored, code, conn=None, user_id=None):
    """Verify a 6-digit code against a stored totp_secret value
    (encrypted or legacy plaintext). On a successful verification of a
    legacy plaintext secret. And only then. The secret is
    transparently re-encrypted in place (needs the open conn + user_id,
    as in login_totp), so existing 2FA logins keep working and upgrade
    themselves on first use after encryption is switched on. A failed
    upgrade write never fails the login: it is best-effort and the
    plaintext value still verifies next time."""
    secret = _totp_resolve_secret(stored)
    if secret is None or not _totp_verify(secret, code):
        return False
    if (conn is not None and user_id is not None
            and not _totp_is_encrypted(stored)
            and _totp_fernet() is not None):
        try:
            conn.execute(
                "UPDATE users SET totp_secret=? WHERE id=?",
                (_totp_store_secret(secret), user_id))
        except Exception:
            pass
    return True


# Loud startup warning when TOTP secrets would be stored as plaintext: a
# missing/invalid ROAD_TOTP_KEY on Render must be noticed, not silent.
# (Runs once at import; _totp_key_status() is the same check on demand.)
_totp_status, _totp_status_detail = _totp_key_status()
if _totp_status != "ok":
    print("WARNING: TOTP secrets will be stored as PLAINTEXT (%s). Set a"
          " valid ROAD_TOTP_KEY (base64 32-byte Fernet key) in the Render"
          " dashboard to encrypt them at rest."
          % _totp_status_detail, flush=True)


# --- email OTP login -------------------------------------------------------
# Passwordless sign-in: a 6-digit code is emailed to the user's
# registered address. The code is stored HASHED (werkzeug hash, like
# passwords), expires after 10 minutes, is single-use, and only the
# newest live code per user works. Sending needs SMTP configured via
# environment (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM);
# with no SMTP config the request fails with a clear message. The
# code is never shown on screen and never logged.
OTP_EXPIRY_MINUTES = 10
OTP_MAX_REQUESTS = 5          # OTP requests per email per 15 minutes
OTP_REQUEST_WINDOW = 900
OTP_MAX_ATTEMPTS = 5          # wrong-code guesses before the live code is cancelled
OTP_VERIFY_WINDOW = 900       # lockout window for OTP-code guesses
OTP_NOT_CONFIGURED_MESSAGE = ("Email login is not set up yet. Ask the site "
                              "owner to configure email sending, or sign in "
                              "with your password.")
# Zack 2026-11-21 22:41: the 6-digit codes (signup verification AND
# login OTP) are sent FROM roadxsolutions@gmail.com. Never any
# other address. The sender is fixed here, not an env override: the
# SMTP credentials for this Gmail arrive at deploy time, and Gmail
# only delivers mail whose From matches the authenticated account.
# SMTP_FROM is intentionally NOT read. A stray env value must never
# change where the codes come from.
CODE_SENDER_EMAIL = "roadxsolutions@gmail.com"
SIGNUP_VERIFY_NOT_CONFIGURED_MESSAGE = ("Email verification is not set up "
    "yet. Ask the site owner to configure email sending, or try again "
    "later.")


# --- email-code auth kill-switch -------------------------------------------
# ROAD_EMAIL_AUTH_ENABLED (default "1"): when "0", the email-code
# features are OFF. OTP login is refused and signup creates the
# account immediately without a verification code (the behaviour
# signup had before email verification existed). Forgot-password
# uses admin-relayed codes (no SMTP) and is untouched. Read per call
# (like _smtp_config, and the same os.environ.get("ROAD_..", default)
# pattern as the other flags) so a Render env change takes effect on
# the next deploy and tests can flip it with os.environ. Any value
# other than "0" means ON.
def _email_auth_enabled():
    """True unless ROAD_EMAIL_AUTH_ENABLED is exactly "0"."""
    try:
        return os.environ.get("ROAD_EMAIL_AUTH_ENABLED", "1").strip() != "0"
    except Exception:
        return True


EMAIL_AUTH_OFF_MESSAGE = (
    "Email login is turned off for now. Sign in with your password.")
SIGNUP_VERIFY_OFF_MESSAGE = (
    "Email verification is turned off for now. Please sign up again.")


def _smtp_config():
    """SMTP settings from the environment, or None when not configured.
    The sender is always CODE_SENDER_EMAIL (see above). SMTP_FROM is
    not read, so a deploy-time env value can never change it."""
    host = (os.environ.get("SMTP_HOST") or "").strip()
    port = os.environ.get("SMTP_PORT") or "587"
    user = (os.environ.get("SMTP_USER") or "").strip()
    password = os.environ.get("SMTP_PASS") or ""
    sender = CODE_SENDER_EMAIL
    if not host or not user or not password:
        return None
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    return {"host": host, "port": port, "user": user,
            "password": password, "from": sender}


def _brevo_sender():
    """(api_key, sender_email, sender_name) from BREVO_API_KEY /
    BREVO_FROM, or None when Brevo is not configured. BREVO_FROM may
    be a plain address or "Name <address>". The sender must be a
    verified sender or domain in Brevo. The key is only ever read
    from the environment, never written in code."""
    api_key = (os.environ.get("BREVO_API_KEY") or "").strip()
    brevo_from = (os.environ.get("BREVO_FROM") or "").strip()
    if not api_key or not brevo_from:
        return None
    match = re.match(r"^(.*?)\s*<([^<>\s]+@[^<>\s]+)>$", brevo_from)
    if match:
        name = match.group(1).strip().strip('"') or "RoadxSolutions"
        return (api_key, match.group(2).strip(), name)
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", brevo_from):
        return (api_key, brevo_from, "RoadxSolutions")
    return None


def _code_email_configured():
    """True when any code email path is configured: Brevo, Resend
    or SMTP. Used to decide whether a password reset code can be
    emailed straight to the user."""
    if _brevo_sender():
        return True
    if (os.environ.get("RESEND_API_KEY") or "").strip() and \
            (os.environ.get("RESEND_FROM") or "").strip():
        return True
    return _smtp_config() is not None


def _send_code_email(to_email, subject, body, not_configured,
                     fail_message):
    """Send one code email. Returns (True, None) or (False, message).

    Render free blocks outbound SMTP ports, so Gmail SMTP cannot
    send from Render even with the right password. The code goes
    through the first configured HTTPS API instead: Brevo when
    BREVO_API_KEY and BREVO_FROM are set, then Resend when
    RESEND_API_KEY and RESEND_FROM are set. The sender must be
    verified in that service. When neither API is configured the
    old SMTP path is used exactly as before. If a configured API
    fails, the next configured path is tried, so one broken key
    does not stop the codes. The code is never logged.
    """
    brevo = _brevo_sender()
    if brevo:
        api_key, sender_email, sender_name = brevo
        payload = json.dumps({
            "sender": {"email": sender_email, "name": sender_name},
            "to": [{"email": to_email}],
            "subject": subject, "textContent": body}).encode()
        req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email", data=payload,
            method="POST",
            headers={"api-key": api_key,
                     "Content-Type": "application/json",
                     "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return (True, None)
        except Exception:
            pass
    api_key = (os.environ.get("RESEND_API_KEY") or "").strip()
    resend_from = (os.environ.get("RESEND_FROM") or "").strip()
    if api_key and resend_from:
        payload = json.dumps({
            "from": resend_from, "to": [to_email],
            "subject": subject, "text": body}).encode()
        req = urllib.request.Request(
            "https://api.resend.com/emails", data=payload,
            method="POST",
            headers={"Authorization": "Bearer %s" % api_key,
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return (True, None)
        except Exception:
            pass
        if brevo:
            return (False, fail_message)
    cfg = _smtp_config()
    if cfg is None:
        if brevo or (api_key and resend_from):
            return (False, fail_message)
        return (False, not_configured)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["from"]
    msg["To"] = to_email
    msg.set_content(body)
    try:
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as smtp:
            smtp.ehlo()
            # A STARTTLS failure is fatal. Never send a login or
            # signup code in plaintext. The one exception is a
            # local test server: SMTP_STARTTLS=0 is honoured only
            # for a localhost host with ALLOW_INSECURE_DEV=1, which
            # production never sets.
            _local_test = (
                os.environ.get("SMTP_STARTTLS", "1").strip() == "0"
                and cfg["host"] in ("127.0.0.1", "localhost", "::1")
                and os.environ.get("ALLOW_INSECURE_DEV") == "1"
                and not os.environ.get("RENDER"))
            if not _local_test:
                smtp.starttls()
                smtp.ehlo()
            smtp.login(cfg["user"], cfg["password"])
            smtp.send_message(msg)
    except Exception:
        return (False, fail_message)
    return (True, None)


def _send_login_otp_email(to_email, code):
    """Send the 6-digit login code."""
    return _send_code_email(
        to_email, "Your RoadxSolutions login code",
        "Your RoadxSolutions login code is: %s\n\n"
        "It expires in %d minutes and can be used once. "
        "If you did not request this code, ignore this email.\n"
        % (code, OTP_EXPIRY_MINUTES),
        OTP_NOT_CONFIGURED_MESSAGE,
        "Could not send the login code right now. Try again "
        "later, or sign in with your password.")


def _send_reset_code_email(to_email, code):
    """Send the 6-digit password reset code. Same Brevo, Resend,
    SMTP path as the login and signup codes."""
    return _send_code_email(
        to_email, "Your RoadxSolutions password reset code",
        "Your RoadxSolutions password reset code is: %s\n\n"
        "Enter it on the Reset Password page with your new password. "
        "It expires in 15 minutes and can be used once. "
        "If you did not request this code, ignore this email.\n"
        % code,
        SIGNUP_VERIFY_NOT_CONFIGURED_MESSAGE,
        "Could not send the reset code right now. Try again later.")


def _send_signup_verify_email(to_email, code):
    """Send the 6-digit signup verification code."""
    return _send_code_email(
        to_email, "Your RoadxSolutions signup code",
        "Your RoadxSolutions signup verification code is: %s\n\n"
        "Enter it to finish creating your account. It expires in %d "
        "minutes and can be used once. If you did not request this "
        "code, ignore this email.\n"
        % (code, OTP_EXPIRY_MINUTES),
        SIGNUP_VERIFY_NOT_CONFIGURED_MESSAGE,
        "Could not send the verification code right now. "
        "Try again later.")


def _otp_fails_inc(email):
    """Record one more failed OTP-code guess; returns the new total."""
    conn = store.connect()
    try:
        conn.execute(
            "INSERT INTO otp_failures (email, fails, updated_at)"
            " VALUES (?,?,?)"
            " ON CONFLICT(email) DO UPDATE SET fails=fails+1,"
            " updated_at=excluded.updated_at",
            (email, 1, time.time()))
        conn.commit()
        row = conn.execute("SELECT fails FROM otp_failures WHERE email=?",
                           (email,)).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def _otp_fails_clear(email):
    """Forget the failed-guess count (correct code used / new code sent)."""
    conn = store.connect()
    try:
        conn.execute("DELETE FROM otp_failures WHERE email=?", (email,))
        conn.commit()
    finally:
        conn.close()


# --- rate limiting (H1/H2): counters live in SQLite (rate_limit_events /
# reset_failures tables, db.py) so the 2 gunicorn workers share ONE
# count. Audit fix 9. The old in-memory dicts gave an attacker 2x the
# allowance and let ~10 reset-code guesses through across workers.
_RATE_MAX_WINDOW = 3600  # longest window in use (login-h); prune older rows


def _rate_limited(key, limit, window):
    """True when `key` has already used `limit` calls in the last
    `window` seconds; otherwise records this call and returns False.
    `key` is a tuple (namespace, identifier). Stored as one string."""
    now = time.time()
    k = ":".join(str(p) for p in key)
    conn = store.connect()
    try:
        # Prune rows older than any window we use, then count this
        # key's attempts inside the window. The DELETE takes the write
        # lock first, so concurrent workers serialise here.
        conn.execute("DELETE FROM rate_limit_events WHERE ts <= ?",
                     (now - _RATE_MAX_WINDOW,))
        n = conn.execute(
            "SELECT COUNT(*) FROM rate_limit_events WHERE key=? AND ts > ?",
            (k, now - window)).fetchone()[0]
        if n >= limit:
            conn.commit()
            return True
        conn.execute("INSERT INTO rate_limit_events (key, ts) VALUES (?,?)",
                     (k, now))
        conn.commit()
        return False
    finally:
        conn.close()


def _reset_fails_inc(email):
    """Record one more failed reset-code guess; returns the new total."""
    conn = store.connect()
    try:
        conn.execute(
            "INSERT INTO reset_failures (email, fails, updated_at)"
            " VALUES (?,?,?)"
            " ON CONFLICT(email) DO UPDATE SET fails=fails+1,"
            " updated_at=excluded.updated_at",
            (email, 1, time.time()))
        conn.commit()
        row = conn.execute("SELECT fails FROM reset_failures WHERE email=?",
                           (email,)).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def _reset_fails_clear(email):
    """Forget the failed-guess count (correct code used / code expired)."""
    conn = store.connect()
    try:
        conn.execute("DELETE FROM reset_failures WHERE email=?", (email,))
        conn.commit()
    finally:
        conn.close()


# --- CSRF (M1): one token per session, sent as a hidden form field or an
# X-CSRF-Token header on fetch calls --------------------------------------
def _csrf_token():
    tok = session.get("_csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf"] = tok
    return tok


def _csrf_valid():
    tok = session.get("_csrf")
    if not tok:
        return False
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not sent:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            sent = data.get("csrf_token")
    return bool(sent) and hmac.compare_digest(str(sent), str(tok))


@app.context_processor
def _inject_csrf():
    # Saved theme for the pre-paint script in base.html: the Settings
    # Theme is the source of truth ('light'/'dark'/'system', '' when
    # logged out. Then the browser's own stored toggle wins).
    saved_theme = ""
    try:
        user = current_user()
        if user:
            saved_theme = (get_settings(user["id"]).get("theme")
                           or "Light").lower()
            if saved_theme not in ("light", "dark", "system"):
                saved_theme = "light"
    except Exception:
        saved_theme = ""
    return {"csrf_token": _csrf_token, "saved_theme": saved_theme,
            "email_auth_enabled": _email_auth_enabled(),
            "invite_required": _invite_required(),
            "contact_form_endpoint": _contact_form_endpoint()}


@app.before_request
def _csrf_check():
    if request.method == "POST" and not _csrf_valid():
        if request.path.startswith("/api/"):
            return jsonify({"ok": False,
                            "error": "Session expired. Reload the page and try again."}), 403
        abort(403)


@app.before_request
def _first_run_setup_guard():
    """First run: while no admin account exists, every page goes to
    the setup page first, so the owner creates the admin login
    before anything else. Static files, the health check, robots
    and the sitemap stay reachable, and the setup page itself is
    always reachable, so leaving setup half done never locks the
    site. The moment an admin exists this guard does nothing and
    the setup page is closed for good."""
    if request.endpoint in ("setup", "static", "health", "robots_txt",
                            "sitemap_xml"):
        return None
    if _admin_exists():
        return None
    if request.path.startswith("/api/"):
        return jsonify({"ok": False,
                        "error": "Finish the admin setup first."}), 503
    return redirect(url_for("setup"))


@app.before_request
def _close_expired_demo_accounts():
    """Auto-close: as soon as a Demo trial ends, the account is deleted.
    Runs on every authenticated request, so a trial ending mid-session
    closes the account on the next request. Admin and Lifetime users
    are never touched. Auth pages are excluded. The login route closes
    an expired account itself, but only after the password checks out
    (a wrong-password attempt must not delete anything)."""
    if request.endpoint in ("login", "login_totp", "login_otp",
                            "login_otp_request", "login_otp_verify",
                            "signup_verify", "signup_verify_resend",
                            "forgot", "reset_password", "static"):
        return None
    if not session.get("user_id"):
        return None
    user = current_user()
    if not user:
        return None
    expired, _ = _demo_status(dict(user))
    if not expired:
        return None
    closed_message = _expiry_closed_message(dict(user))
    _close_expired_demo(dict(user))
    flash(closed_message)
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": closed_message}), 403
    return redirect(url_for("login"))


@app.before_request
def _refuse_blocked_users():
    """Owner block: a blocked user's sessions die the moment the admin
    blocks them (session_version bump, same mechanism as a password
    change), but refuse here too so any still-valid session is killed
    on its next request. Blocked users keep their data and plan.     only access is disabled. And unblock restores it."""
    if request.endpoint in ("login", "login_totp", "login_otp",
                            "login_otp_request", "login_otp_verify",
                            "signup_verify", "signup_verify_resend",
                            "forgot", "reset_password", "static"):
        return None
    if not session.get("user_id"):
        return None
    # Check the blocked flag BEFORE the session-version comparison:
    # blocking bumps session_version, so current_user() returns None
    # for this session and the flash below would never survive.
    user = _user_row_by_id(session.get("user_id"))
    if not user or not _is_blocked(user):
        return None
    session.clear()
    flash(BLOCKED_MESSAGE)
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": BLOCKED_MESSAGE}), 403
    return redirect(url_for("login"))


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Strict-Transport-Security",
                            "max-age=31536000; includeSubDomains")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; "
        "style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
        "connect-src 'self' https://formspree.io; "
        "form-action 'self' https://formspree.io")
    # Static assets: versioned CSS/JS (?v=.. in templates. Bump the
    # version when they change) cache forever; unversioned files
    # (logo) keep a short max-age so a deploy is not served stale.
    if request.path.startswith("/static/"):
        if request.args.get("v"):
            resp.headers["Cache-Control"] = \
                "public, max-age=31536000, immutable"
        else:
            resp.headers["Cache-Control"] = "public, max-age=3600"
    else:
        # L5 (2026-12-10): dynamic pages carry per-user data. Never let
        # a shared cache store them, and never let a browser reuse them.
        resp.headers["Cache-Control"] = "private, no-store"
    return resp


# --- friendly error pages (audit fix 2): the old defaults were Flask's
# bare "Forbidden / Not Found / Internal Server Error" pages with no way
# back. Rendering a template runs _inject_csrf, which re-issues a valid
# CSRF token, so a 403 can be fixed by one reload.
@app.errorhandler(400)
def _handle_400(err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False,
                        "error": "Bad request. Please try again."}), 400
    return render_template("error_page.html", code=400,
                           title="Bad request",
                           message=("The request could not be understood. "
                                    "Reload the page and try again."),
                           show_reload=True,
                           user=current_user()), 400


@app.errorhandler(415)
def _handle_415(err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False,
                        "error": "Unsupported media type."}), 415
    return render_template("error_page.html", code=415,
                           title="Unsupported media type",
                           message=("The request was sent in a format this "
                                    "page does not accept. Reload the page "
                                    "and try again."),
                           show_reload=True,
                           user=current_user()), 415


@app.errorhandler(403)
def _handle_403(err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False,
                        "error": "Session expired. Reload the page and try again."}), 403
    # Delete-account double-submit: the first submit already deleted the
    # account and cleared the session (which also wipes the CSRF token),
    # so a retry of the same form no longer matches any token and lands
    # here. The account is gone, not "unchanged". Send the user to the
    # login page with the honest outcome instead of the scary
    # "Session expired / nothing was changed" page. CSRF still blocked
    # the request; only the landing page changes, and only for a browser
    # that just deleted an account (the delete route marks the fresh
    # session with account_deleted). A still-logged-in user with a stale
    # token keeps the normal 403 page below, so a genuinely stale token
    # stays visible, and a random logged-out POST gets the normal 403.
    if (request.method == "POST"
            and request.path == "/settings/delete-account"
            and session.get("account_deleted")):
        queued = [m for _c, m in session.get("_flashes", [])]
        if "Your account has been deleted." not in queued:
            flash("Your account has been deleted.")
        return redirect(url_for("login"))
    if request.path.startswith("/admin") and current_user():
        title = "Admin only"
        message = "Only the site admin can open this page."
        show_reload = False
    else:
        title = "Session expired"
        message = ("Your session expired, or this page was opened before the "
                   "site restarted. Reload the page and try again.")
        show_reload = True
    return render_template("error_page.html", code=403, title=title,
                           message=message, show_reload=show_reload,
                           user=current_user()), 403


@app.errorhandler(404)
def _handle_404(err):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "Not found."}), 404
    return render_template("error_page.html", code=404,
                           title="Page not found",
                           message="This page does not exist, or it was moved.",
                           show_reload=False,
                           user=current_user()), 404


@app.errorhandler(500)
def _handle_500(err):
    app.logger.exception("Unhandled error on %s", request.path)
    _sentry_capture(err, context="http 500 %s" % request.path)
    if request.path.startswith("/api/"):
        return jsonify({"ok": False,
                        "error": "Something went wrong. Please try again."}), 500
    return render_template("error_page.html", code=500,
                           title="Something went wrong",
                           message=("Please reload the page and try again. If it "
                                    "keeps happening, let the site admin know."),
                           show_reload=True,
                           user=current_user()), 500


# --- admin seeding (C1): the admin comes from env vars, NEVER from
# "first signup wins" -----------------------------------------------------

# --- Sentry error tracking, env gated --------------------------------------
# Set SENTRY_DSN on Render and unexpected errors are reported to
# Sentry. With no DSN nothing is sent and nothing changes. This is
# a tiny reporter built on the standard library, so no new
# dependency is needed. It only sends the error type, message and
# traceback. It never sends form data, codes or passwords.
def _sentry_capture(exc, context=""):
    dsn = (os.environ.get("SENTRY_DSN") or "").strip()
    if not dsn:
        return False
    try:
        parsed = urllib.parse.urlparse(dsn)
        project = parsed.path.strip("/").split("/")[0]
        if not parsed.username or not parsed.hostname or not project:
            return False
        event_id = uuid.uuid4().hex
        event = {
            "event_id": event_id,
            "timestamp": time.time(),
            "platform": "python",
            "level": "error",
            "logger": "roadxsolutions",
            "message": {"formatted": "%s: %s" % (type(exc).__name__, exc)},
            "tags": {"context": context or "app"},
            "exception": {"values": [{
                "type": type(exc).__name__,
                "value": str(exc),
                "stacktrace": {"frames": [
                    {"filename": frame.filename,
                     "function": frame.name,
                     "lineno": frame.lineno}
                    for frame in traceback.extract_tb(
                        exc.__traceback__)][-20:]},
            }]},
        }
        envelope = "\n".join([
            json.dumps({"event_id": event_id,
                        "dsn": dsn}),
            json.dumps({"type": "event"}),
            json.dumps(event),
        ]).encode()
        url = "%s://%s/api/%s/envelope/" % (
            parsed.scheme or "https", parsed.hostname, project)
        req = urllib.request.Request(
            url, data=envelope, method="POST",
            headers={"Content-Type": "application/x-sentry-envelope",
                     "X-Sentry-Auth": (
                         "Sentry sentry_version=7, "
                         "sentry_client=roadx/1.0, "
                         "sentry_key=%s" % parsed.username)})
        def _send():
            try:
                urllib.request.urlopen(req, timeout=5).read()
            except Exception:
                pass
        threading.Thread(target=_send, daemon=True).start()
        return True
    except Exception:
        return False


def _seed_admin():
    """Create (or promote) the admin account from ROAD_ADMIN_EMAIL /
    ROAD_ADMIN_PASSWORD when the database has no admin yet. Never
    overwrites an existing admin's password. Safe to run in every
    worker. The second one just finds the admin already there."""
    email = os.environ.get("ROAD_ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("ROAD_ADMIN_PASSWORD", "")
    if not email or not password:
        return
    conn = store.connect()
    try:
        if conn.execute("SELECT id FROM users WHERE is_admin=1 LIMIT 1").fetchone():
            return
        existing = conn.execute(
            "SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            conn.execute("UPDATE users SET is_admin=1 WHERE id=?",
                         (existing["id"],))
            conn.commit()
            print("Seeded admin: promoted existing user %s to admin."
                  % email, flush=True)
            return
        username = (email.split("@")[0] or "admin")[:50]
        base, n = username, 1
        while conn.execute("SELECT id FROM users WHERE username=?",
                           (username,)).fetchone():
            n += 1
            username = "%s%d" % (base, n)
        try:
            conn.execute(
                "INSERT INTO users (email, username, password_hash, is_admin,"
                " created_at) VALUES (?,?,?,?,?)",
                (email, username, generate_password_hash(password), 1,
                 now_str()))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()  # another worker seeded first
            return
        print("Seeded admin account %s from ROAD_ADMIN_EMAIL."
              % email, flush=True)
    finally:
        conn.close()


_seed_admin()


def _admin_exists():
    """True when the database already has an admin account. Checked
    on every page request until setup is done, so the setup page
    closes the moment the first admin exists, whether it came from
    the setup page or from the ROAD_ADMIN_EMAIL env seed."""
    conn = store.connect()
    try:
        return conn.execute(
            "SELECT id FROM users WHERE is_admin=1 LIMIT 1").fetchone() \
            is not None
    finally:
        conn.close()


def _bump_session_version(user_id):
    """Invalidate every existing session for a user (M2). Called on any
    password change, reset, or admin-set password."""
    conn = store.connect()
    try:
        conn.execute("UPDATE users SET session_version=session_version+1"
                     " WHERE id=?", (user_id,))
        conn.commit()
    finally:
        conn.close()


def _log_admin_action(admin_id, target_user_id, action):
    """Audit trail for admin password changes and reset-code use (L7)."""
    conn = store.connect()
    try:
        conn.execute(
            "INSERT INTO admin_audit (admin_id, target_user_id, action, ip,"
            " created_at) VALUES (?,?,?,?,?)",
            (admin_id, target_user_id, action, request.remote_addr, now_str()))
        conn.commit()
    finally:
        conn.close()


def _login_user(user, remember):
    """Fresh session on login/signup (M4): clear any pre-login session,
    then store the user id and the session version (M2).

    Audit fix 1: the CSRF token survives the clear. A login/signup form
    rendered before this login keeps working. Without this, its token
    died with the old session and the submit 403'd."""
    csrf = session.get("_csrf")
    session.clear()
    if csrf:
        session["_csrf"] = csrf
    session["user_id"] = user["id"]
    session["sv"] = user["session_version"]
    session.permanent = bool(remember)


def _user_row_by_id(uid):
    """User row by id WITHOUT the session-version check in
    current_user(). Needed by the blocked-user guard: blocking bumps
    session_version, so current_user() returns None for a blocked
    user's live session before the blocked check can run. The user
    would land on a plain login page with no explanation."""
    if not uid:
        return None
    conn = store.connect()
    try:
        return conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    finally:
        conn.close()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = store.connect()
    try:
        row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    # M2: a session whose version no longer matches was killed by a
    # password change. The user must log in again.
    if session.get("sv") != row["session_version"]:
        return None
    return row


def login_required(fn):
    from functools import wraps

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            # Tell the user why they landed on the login page instead of
            # silently bouncing them. Footer Quick Links are labelled
            # "login required", and this flash is the matching notice.
            flash("Please log in first. That page needs an account.")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    from functools import wraps

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if not user["is_admin"]:
            abort(403)
        return fn(*args, **kwargs)

    return wrapper


def get_settings(user_id):
    conn = store.connect()
    try:
        row = conn.execute("SELECT * FROM settings WHERE user_id=?", (user_id,)).fetchone()
        if row is None:
            # Audit fix 6: INSERT OR IGNORE. Two simultaneous first
            # requests for a new user used to race and the second 500'd
            # on the PRIMARY KEY. Re-select afterwards either way.
            conn.execute("INSERT OR IGNORE INTO settings (user_id) VALUES (?)", (user_id,))
            conn.commit()
            row = conn.execute("SELECT * FROM settings WHERE user_id=?", (user_id,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def selected_cargo(settings):
    out = []
    if settings.get("cargo_general"):
        out.append("general")
    if settings.get("cargo_fresh"):
        out.append("fresh")
    if settings.get("cargo_reefer"):
        out.append("reefer")
    return tuple(out) or ("general", "fresh", "reefer")


def carrier_dict(row):
    d = dict(row)
    # Audit fix 10: a malformed stored value (only reachable by direct
    # DB edits) used to 500 every list/CSV request for that user.
    for key in ("cargo_carried", "cargo_categories"):
        try:
            d[key] = json.loads(d[key] or "[]")
        except (ValueError, TypeError):
            d[key] = []
    return d


def _log_check(conn, user_id, scan_id, rec):
    conn.execute(
        "INSERT INTO scan_log (user_id, scan_id, mc_number, status, entity,"
        " power_units, cargo, checked_at, note) VALUES (?,?,?,?,?,?,?,?,?)",
        (user_id, scan_id, rec["mc_number"], rec["status"],
         rec.get("entity_type") or "", rec.get("power_units") or "",
         ", ".join(rec.get("cargo_carried") or []), now_time(),
         rec.get("note") or ""))
    conn.execute(
        "INSERT INTO check_history (user_id, mc_number, authority_status, checked_at)"
        " VALUES (?,?,?,?)",
        (user_id, rec["mc_number"], rec.get("authority_status") or "",
         now_str()))


# ---------------------------------------------------------------- scan engine

RUNNING_SCANS = {}   # user_id -> {"stop": Event, "thread": Thread}
RUNNING_MOTUS = {}   # user_id -> {"stop": Event, "thread": Thread}

# Scan speed: several MCs checked at once, SAFER requests rotating
# over egress IPs. More configured egresses (relays/proxies) = more
# parallel checks before any one IP is rate-limited, so the default
# worker count adapts: 10 + 4 per extra egress, capped at 20. The
# per-egress cooldown still slows a blocked IP down automatically.
# ROAD_SCAN_WORKERS overrides.
def _default_scan_workers():
    egresses = 1  # direct
    for env_name in ("ROAD_SAFER_RELAY_URLS", "ROAD_SAFER_RELAY_URL",
                     "ROAD_PROXIES"):
        egresses += len([x for x in
                         os.environ.get(env_name, "").split(",")
                         if x.strip()])
    return min(20, 10 + 4 * max(0, egresses - 1))


SCAN_WORKERS = _default_scan_workers()
try:
    if os.environ.get("ROAD_SCAN_WORKERS"):
        SCAN_WORKERS = max(1, int(os.environ["ROAD_SCAN_WORKERS"]))
except (TypeError, ValueError):
    SCAN_WORKERS = _default_scan_workers()
_DB_WRITE_LOCK = threading.Lock()  # serialise SQLite writes from workers

# --- global scan concurrency cap -----------------------------------------
# One user (or several users together) must not be able to exhaust the
# free tier or get SAFER to rate-limit the server IP: at most
# ROAD_MAX_CONCURRENT_SCANS scans + Motus runs may be running at once
# across ALL users (default 3). The cap is a per-process semaphore. # gunicorn runs a single worker (gunicorn.conf.py: workers=1), so one
# process is the whole server. A start/resume/Motus launch acquires a
# slot non-blocking; the background thread releases it in its finally
# block when the run ends. When the cap is hit the launch is REFUSED
# with SCAN_BUSY_MESSAGE ("Server is busy. Try again in a bit") and
# HTTP 503 / a flash message. Never a hang, never a 500. The
# per-user one-scan rule and the Demo 10,000-MC cap are untouched and
# are still checked first; this cap only limits the server-wide total.
try:
    MAX_CONCURRENT_SCANS = max(
        1, int(os.environ.get("ROAD_MAX_CONCURRENT_SCANS", "3")))
except (TypeError, ValueError):
    # A bad env value must never crash startup. Fall back to 3.
    MAX_CONCURRENT_SCANS = 3
SCAN_BUSY_MESSAGE = "Server is busy. Try again in a bit."
_SCAN_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)


def _acquire_scan_slot():
    """Non-blocking acquire of one global scan slot. True when a
    scan / Motus run may start, False when the server is at the cap."""
    return _SCAN_SEMAPHORE.acquire(blocking=False)


def _release_scan_slot():
    """Release one global scan slot. Safe to call when no slot is held
    (e.g. a run_scan invoked directly in tests). BoundedSemaphore
    raises ValueError on over-release, which is swallowed here."""
    try:
        _SCAN_SEMAPHORE.release()
    except ValueError:
        pass


# --- log retention ---------------------------------------------------------
# scan_log + check_history grow by 2 rows per MC checked, unbounded
# (a 10,000-MC scan writes 20,000 rows). Keep the last 90 days
# (ROAD_LOG_RETENTION_DAYS); pruning runs when a scan / Motus run
# finishes, when the tables were just written to anyway. LOG ROWS
# ONLY. Carriers, scans, motus_runs, notes, error_mcs and every
# other table are never touched.
try:
    LOG_RETENTION_DAYS = max(
        1, int(os.environ.get("ROAD_LOG_RETENTION_DAYS", "90")))
except (TypeError, ValueError):
    LOG_RETENTION_DAYS = 90


def _prune_old_logs():
    """Delete scan_log / check_history rows older than LOG_RETENTION_DAYS.

    check_history.checked_at is a full datetime, so it prunes directly.
    scan_log.checked_at is only a time (HH:MM:SS), so scan_log rows are
    pruned through their parent scan / Motus run start date instead;
    a scan_log row whose parent is gone is left alone (never delete
    what cannot be dated). Best-effort: never raises. A prune
    failure must not fail the scan that just finished.
    Returns (scan_log_deleted, check_history_deleted)."""
    try:
        cutoff = (datetime.now() - timedelta(days=LOG_RETENTION_DAYS)
                  ).strftime("%Y-%m-%d %H:%M:%S")
        conn = store.connect()
        try:
            cur1 = conn.execute(
                "DELETE FROM check_history WHERE checked_at < ?", (cutoff,))
            cur2 = conn.execute(
                "DELETE FROM scan_log WHERE scan_id IN"
                " (SELECT scan_id FROM scans WHERE started_at < ?)",
                (cutoff,))
            cur3 = conn.execute(
                "DELETE FROM scan_log WHERE scan_id LIKE 'motus-%' AND"
                " CAST(substr(scan_id, 7) AS INTEGER) IN"
                " (SELECT id FROM motus_runs WHERE created_at < ?)",
                (cutoff,))
            conn.commit()
            return cur2.rowcount + cur3.rowcount, cur1.rowcount
        finally:
            conn.close()
    except Exception:
        app.logger.exception("Log pruning failed")
        return 0, 0


# --- list pagination -------------------------------------------------------
# Long HTML lists (Qualified Carriers, History, Error MCs) render ~50
# rows per page with prev/next links. CSV exports stay full-export. # the export path runs before pagination and is never sliced.
PAGE_SIZE = 50


def _page_number(args):
    """?page= value, clamped to >= 1 (garbage -> 1)."""
    try:
        page = int(args.get("page") or 1)
    except (TypeError, ValueError):
        page = 1
    return max(1, page)


def _paginate_rows(rows, page):
    """Slice an already-filtered list for one page. Returns
    (page_rows, total, pages, page) with page clamped into range."""
    total = len(rows)
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages)
    start = (page - 1) * PAGE_SIZE
    return rows[start:start + PAGE_SIZE], total, pages, page


def _page_links(endpoint, base_args, page, pages):
    """Prev/next URLs for a paginated list, keeping every other query
    param (filters, scan_id, sort,..). base_args must not contain
    'page'. It is set here. Returns (prev_url_or_None,
    next_url_or_None)."""
    args = {k: v for k, v in base_args.items() if k != "page"}
    prev_url = url_for(endpoint, page=page - 1, **args) if page > 1 else None
    next_url = url_for(endpoint, page=page + 1, **args) \
        if page < pages else None
    return prev_url, next_url


def mark_stale_scans_paused(user_id):
    """A scan whose DB row still says 'running' but has no live thread is a
    leftover from an earlier session (e.g. the server restarted mid-scan).
    It must never restart on its own. Mark it Paused so it only continues
    when the user presses Resume Scan."""
    if user_id in RUNNING_SCANS:
        return
    conn = store.connect()
    try:
        conn.execute(
            "UPDATE scans SET status='Paused' WHERE user_id=? AND status='running'",
            (user_id,))
        conn.commit()
    finally:
        conn.close()


def _failed_rec(identifier, exc):
    """Error-shaped record for a check that raised unexpectedly. One bad
    MC must never kill the scan."""
    return {"mc_number": str(identifier), "status": "Error",
            "note": "Check failed: %s" % exc, "qualified": False,
            "fetch_error": True, "error": str(exc), "entity_type": "",
            "usdot_number": "", "legal_name": "", "dba_name": "",
            "authority_status": "", "cargo_carried": [],
            "cargo_categories": [], "address_line1": "", "city": "",
            "state": "", "phone": "", "power_units": ""}


def _scan_cache_ttl():
    """Seconds a found SAFER record may be reused by a repeat scan
    (ROAD_SCAN_CACHE_TTL, default 600; 0 = always fetch live). An
    authority change inside the window is seen after expiry."""
    try:
        return max(0.0, float(os.environ.get("ROAD_SCAN_CACHE_TTL", "600")))
    except (TypeError, ValueError):
        return 600.0


def _safe_check_mc(mc, cargo_types):
    # Repeat scans reuse found records for a short TTL instead of
    # re-hammering SAFER (see _scan_cache_ttl); classification is
    # recomputed from the record every time.
    # The TypeError fallback keeps older two-argument check_mc doubles
    # (tests, and any other caller that replaced check_mc) working.
    ttl = _scan_cache_ttl()
    try:
        try:
            return check_mc(mc, cargo_types, use_cache=ttl > 0,
                            cache_ttl=ttl or None)
        except TypeError:
            try:
                return check_mc(mc, cargo_types, use_cache=False)
            except TypeError:
                return check_mc(mc, cargo_types)
    except Exception as exc:
        return _failed_rec(mc, exc)


def _safe_check_usdot(usdot, cargo_types):
    # Same short-TTL scan cache as _safe_check_mc, same fallbacks.
    ttl = _scan_cache_ttl()
    try:
        try:
            return check_usdot(usdot, cargo_types, use_cache=ttl > 0,
                               cache_ttl=ttl or None)
        except TypeError:
            try:
                return check_usdot(usdot, cargo_types, use_cache=False)
            except TypeError:
                return check_usdot(usdot, cargo_types)
    except Exception as exc:
        return _failed_rec(usdot, exc)


def _write_scan_result(user_id, scan_db_id, scan_id, rec,
                       current_mc=None, conn=None, commit=True):
    """Persist one finished check: log + qualified/error rows + counters.

    Runs under the write lock. SQLite writes from parallel workers must
    not interleave. current_mc is the scan engine's contiguous
    watermark (highest MC with every MC up to it final); resume
    continues after it and never skips a still-retrying MC. Callers
    that pass no watermark keep the old highest-finished behaviour.
    """
    if rec.get("status") == "Error":
        # A failed check is never a final scan result any more. The
        # engine keeps it in the retry queue until SAFER answers or
        # the user stops the scan.
        raise ValueError("Error results stay in the retry queue")
    mc = int(rec["mc_number"])
    with _DB_WRITE_LOCK:
        own_conn = conn is None
        if own_conn:
            conn = store.connect()
        try:
            _log_check(conn, user_id, scan_id, rec)
            if rec["qualified"]:
                # Dedupe: a re-scan of the same MC must not add a second
                # row for the same user+MC+source. (Runs under the write
                # lock, so the check-then-insert cannot race a parallel
                # worker; there is no UNIQUE index to use INSERT OR
                # IGNORE with, and adding one would fail on live DBs
                # that already hold duplicates.)
                # Upsert: a re-scan of the same MC must not add a
                # second row for the same user+MC+source. Instead the
                # existing row is refreshed (new scan_id, fresh SAFER
                # data, new checked_at), so per-scan lists stay right.
                row = conn.execute(
                    "SELECT id FROM carriers WHERE user_id=? AND mc_number=?"
                    " AND source='scan' LIMIT 1",
                    (user_id, rec["mc_number"])).fetchone()
                vals = (scan_id, rec.get("usdot_number") or "",
                        rec.get("legal_name") or "",
                        rec.get("dba_name") or "",
                        rec.get("entity_type") or "",
                        rec.get("authority_status") or "",
                        json.dumps(rec.get("cargo_carried") or []),
                        json.dumps(rec.get("cargo_categories") or []),
                        rec.get("address_line1") or "", rec.get("city") or "",
                        rec.get("state") or "", rec.get("phone") or "",
                        rec.get("power_units") or "", now_str())
                if row:
                    conn.execute(
                        "UPDATE carriers SET scan_id=?, usdot_number=?,"
                        " legal_name=?, dba_name=?, entity_type=?,"
                        " authority_status=?, cargo_carried=?,"
                        " cargo_categories=?, address_line1=?, city=?,"
                        " state=?, phone=?, power_units=?, checked_at=?"
                        " WHERE id=?", vals + (row["id"],))
                else:
                    conn.execute(
                        "INSERT INTO carriers (user_id, scan_id, source, mc_number,"
                        " usdot_number, legal_name, dba_name, entity_type,"
                        " authority_status, cargo_carried, cargo_categories,"
                        " address_line1, city, state, phone, power_units, checked_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (user_id, scan_id, "scan", rec["mc_number"]) + vals[1:])
            # SAFER finally answered, so this MC leaves the pending
            # retry queue in the same transaction as its result.
            conn.execute(
                "DELETE FROM pending_checks WHERE user_id=?"
                " AND source='scan' AND kind='mc' AND identifier=?",
                (user_id, str(rec["mc_number"])))
            conn.execute(
                "UPDATE scans SET current_mc=MAX(COALESCE(current_mc,0),?),"
                " checked=checked+1, qualified=qualified+?,"
                " not_found=not_found+? WHERE id=?",
                (mc if current_mc is None else current_mc,
                 1 if rec["qualified"] else 0,
                 1 if rec["status"] == "Not Found" else 0, scan_db_id))
            if commit:
                conn.commit()
        finally:
            if own_conn:
                conn.close()


# --- scan retry queue ------------------------------------------------------
# A failed check during a scan is transient. Above all SAFER
# rate-limiting or blocking the egress IP after a burst of checks.
# Recording those MCs as final Errors was the old bug where every MC
# after the block turned into an Error. Now a failed MC stays in the
# retry queue with a growing wait between tries, the rest of the
# scan carries on, and the MC only leaves the queue when SAFER
# answers or the user presses Stop. There is no attempt limit and
# no final Error. A record SAFER says does not exist is Not Found,
# a final answer that is never retried. Counters move only on the
# final result, never per retry. The queue is mirrored in the
# pending_checks table with the reason in plain words, so Stop and
# Resume, the dashboard and the waiting list all show the same
# truth, and Census facts found so far show as provisional, never
# as Qualified.


def _retry_backoff_seconds(attempt):
    """Wait before the next try of a failed MC: 30s, 1m, 2m, 5m and
    then 5m each time. ROAD_SCAN_RETRY_BASE and ROAD_SCAN_RETRY_CAP
    tune it in seconds. Tests shrink both. The older
    ROAD_SCAN_RETRY_PAUSE still works as the base when set."""
    raw_base = os.environ.get("ROAD_SCAN_RETRY_BASE") or \
        os.environ.get("ROAD_SCAN_RETRY_PAUSE")
    try:
        base = float(raw_base) if raw_base else 30.0
    except (TypeError, ValueError):
        base = 30.0
    try:
        cap = float(os.environ.get("ROAD_SCAN_RETRY_CAP", "300"))
    except (TypeError, ValueError):
        cap = 300.0
    base = max(0.0, base)
    cap = max(base, cap)
    return min(cap, base * (2 ** max(0, attempt - 1)))


def _is_rate_limited(rec):
    if rec.get("rate_limited") or rec.get("cooldown_rejected"):
        return True
    text = "%s %s" % (rec.get("note") or "", rec.get("error") or "")
    return "HTTP 403" in text or "HTTP 429" in text


def _human_error_reason(rec):
    """Why a check could not finish, in plain words for the user."""
    text = ("%s %s" % (rec.get("note") or "",
                       rec.get("error") or "")).lower()
    if _is_rate_limited(rec):
        return ("SAFER is limiting our requests right now. "
                "We will try again after a short wait.")
    if "timed out" in text or "timeout" in text or "stalled" in text:
        return "SAFER took too long to answer. We will try again."
    if "http 5" in text:
        return "SAFER had a server problem. We will try again."
    if "not a carrier snapshot" in text:
        return ("SAFER sent a block or maintenance page instead of "
                "the carrier record. We will try again.")
    if "could not save" in text:
        return "We could not save this check. We will try again."
    return "The check could not finish. We will try again."


def _retry_pause_seconds(attempt):
    """Wait before retrying after a rate limit: the shared SAFER
    cooldown when one is running, else the normal backoff."""
    remaining = 0.0
    try:
        remaining = cooldown_remaining()
    except Exception:
        remaining = 0.0
    if remaining > 0:
        return remaining
    return _retry_backoff_seconds(attempt)


def _pending_upsert(user_id, scan_id, source, kind, identifier,
                    status, reason, attempts, next_retry_at,
                    census_rec=None, cargo_types=None, conn=None):
    """Mirror one waiting check in pending_checks. Best effort. A
    failure here must never kill the scan, because the in-memory
    queue still holds the MC."""
    try:
        with _DB_WRITE_LOCK:
            own_conn = conn is None
            if own_conn:
                conn = store.connect()
            try:
                conn.execute(
                    "INSERT INTO pending_checks (user_id, scan_id, source,"
                    " kind, identifier, status, reason, attempts,"
                    " next_retry_at, census_json, cargo_types, created_at,"
                    " updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(user_id, source, kind, identifier)"
                    " DO UPDATE SET scan_id=excluded.scan_id,"
                    " status=excluded.status, reason=excluded.reason,"
                    " attempts=excluded.attempts,"
                    " next_retry_at=excluded.next_retry_at,"
                    " census_json=COALESCE(excluded.census_json,"
                    " pending_checks.census_json),"
                    " cargo_types=COALESCE(excluded.cargo_types,"
                    " pending_checks.cargo_types),"
                    " updated_at=excluded.updated_at",
                    (user_id, scan_id, source, kind, str(identifier),
                     status, reason, attempts, next_retry_at,
                     json.dumps(census_rec) if census_rec else None,
                     json.dumps(list(cargo_types)) if cargo_types
                     else None, now_str(), now_str()))
                conn.commit()
            finally:
                if own_conn:
                    conn.close()
    except Exception:
        app.logger.exception("Could not save pending check %s",
                             identifier)


def _census_cache_ttl():
    """Seconds a Census row may be reused (default 6 hours). Census
    changes slowly, and a repeat scan should not ask Socrata for
    the same MCs again. ROAD_CENSUS_CACHE_TTL=0 turns it off."""
    try:
        return max(0.0, float(
            os.environ.get("ROAD_CENSUS_CACHE_TTL", "21600")))
    except (TypeError, ValueError):
        return 21600.0


def _fetch_census_batch_cached(batch):
    """Census batch with the DB cache in front of Socrata.

    Cached rows and cached misses are served locally. Only the
    MCs the cache does not know go to Socrata, in one query, and a
    successful answer is stored for next time. A failed query
    returns None exactly like fetch_census_batch, so the batch
    falls back to SAFER and nothing is cached from a failure."""
    ttl = _census_cache_ttl()
    mcs = [str(int(m)) for m in batch]
    if ttl <= 0 or not census_prefilter_enabled():
        return fetch_census_batch(batch)
    now = time.time()
    out = {}
    misses = []
    try:
        conn = store.connect()
        try:
            marks = ",".join("?" for _ in mcs)
            rows = conn.execute(
                "SELECT mc_number, row_json, fetched_at"
                " FROM census_cache WHERE mc_number IN (%s)" % marks,
                mcs).fetchall()
        finally:
            conn.close()
    except Exception:
        rows = []
    fresh = {}
    for row in rows:
        if now - (row["fetched_at"] or 0) <= ttl:
            fresh[row["mc_number"]] = row["row_json"]
    for mc in mcs:
        if mc in fresh:
            if fresh[mc]:
                try:
                    out[mc] = json.loads(fresh[mc])
                except (TypeError, ValueError):
                    misses.append(mc)
        else:
            misses.append(mc)
    if not misses:
        return out
    fetched = fetch_census_batch([int(m) for m in misses])
    if fetched is None:
        # Census is unhappy. Cached rows we already have are still
        # honest, so use them and let SAFER decide the rest. With
        # nothing cached, report the failure as before.
        return out if out else None
    out.update(fetched)
    try:
        with _DB_WRITE_LOCK:
            conn = store.connect()
            try:
                conn.executemany(
                    "INSERT INTO census_cache (mc_number, row_json,"
                    " fetched_at) VALUES (?,?,?)"
                    " ON CONFLICT(mc_number) DO UPDATE SET"
                    " row_json=excluded.row_json,"
                    " fetched_at=excluded.fetched_at",
                    [(mc, json.dumps(fetched[mc]) if mc in fetched
                      else None, now) for mc in misses])
                conn.execute(
                    "DELETE FROM census_cache WHERE fetched_at < ?",
                    (now - max(ttl * 4, 86400),))
                conn.commit()
            finally:
                conn.close()
    except Exception:
        app.logger.exception("Could not store census cache rows")
    return out


def _persist_scan_stats(scan_db_id, stats, conn=None):
    """Store the live scan counters the dashboard reads after the
    run ends. During the run the same numbers live in memory."""
    try:
        with _DB_WRITE_LOCK:
            own_conn = conn is None
            if own_conn:
                conn = store.connect()
            try:
                conn.execute(
                    "UPDATE scans SET census_skipped=?, safer_calls=?,"
                    " provisional=?, retrying=? WHERE id=?",
                    (stats.get("census_skipped", 0),
                     stats.get("safer_calls", 0),
                     stats.get("provisional", 0),
                     stats.get("retrying", 0), scan_db_id))
                conn.commit()
            finally:
                if own_conn:
                    conn.close()
    except Exception:
        app.logger.exception("Could not store scan stats")


def _recompute_scan_counters(conn, scan):
    """Set a scan counters from its saved final results.

    Resume starts again from the watermark, so MCs past the
    watermark that already finished get checked again. Without
    this, checked and qualified counted those MCs twice and could
    pass the scan total. Counting distinct MCs with a final result
    in scan_log first keeps the counters honest. Provisional and
    waiting rows are not final and do not count."""
    rows = conn.execute(
        "SELECT mc_number, status, note FROM scan_log"
        " WHERE user_id=? AND scan_id=?",
        (scan["user_id"], scan["scan_id"])).fetchall()
    final = {}
    census_skipped = 0
    for row in rows:
        status = row["status"] or ""
        if status in ("Waiting for SAFER", "Retrying"):
            continue
        try:
            mc = int(row["mc_number"])
        except (TypeError, ValueError):
            continue
        if not (scan["start_mc"] <= mc <= scan["end_mc"]):
            continue
        if mc not in final:
            final[mc] = status
            if (row["note"] or "").startswith("Census pre-filter"):
                census_skipped += 1
        elif status == "Qualified":
            final[mc] = status
    checked = len(final)
    qualified = sum(1 for v in final.values() if v == "Qualified")
    not_found = sum(1 for v in final.values() if v == "Not Found")
    conn.execute(
        "UPDATE scans SET checked=?, qualified=?, not_found=?,"
        " census_skipped=? WHERE id=?",
        (checked, qualified, not_found, census_skipped, scan["id"]))
    return checked, qualified, not_found


def run_scan(user_id, scan_db_id, scan_id, start_mc, end_mc, cargo_types,
             fleet=(None, None), commodity=None):
    """Background thread: walk an MC range, checking each against SAFER.

    Census pre-filter first, pipelined: census batches are fetched
    in parallel ahead of the SAFER workers, so while one batch of
    candidates is being verified on SAFER the next batches are
    already on their way. MCs census proves cannot qualify are
    recorded as Skip without a SAFER call. Candidates are verified
    on SAFER and Qualified only after SAFER confirms. Any census
    failure sends that batch down the SAFER path.

    A failed SAFER check never becomes a final Error. The MC waits
    in the retry queue with a growing wait, the rest of the scan
    carries on, and it is tried again until SAFER answers or the
    user presses Stop. While it waits, Census facts that match show
    as provisional, clearly not Qualified. Not Found is a final
    answer and is never retried.

    current_mc is a contiguous watermark, the highest MC such that
    every MC up to it has a final result, so Stop and Resume never
    skip an MC that was still waiting to retry."""
    entry = RUNNING_SCANS[user_id]
    stop = entry["stop"]
    started = time.time()
    stats = {"census_skipped": 0, "safer_calls": 0, "provisional": 0,
             "retrying": 0, "next_retry_at": 0.0,
             "waiting_message": "", "started_at": started}
    scan_error = ""
    entry["stats"] = stats
    commodity_keywords = None
    if commodity:
        commodity_keywords = (COMMODITIES.get(commodity) or {}).get(
            "keywords")
    write_conn = store.connect()
    census_pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=max(1, census_parallel_batches()))
    try:
        # Fresh MCs in range order. Taken MCs are marked in a set
        # instead of removed from a deque, so census skips anywhere
        # in the next stretch can be written in one big batch.
        pending = list(range(start_mc, end_mc + 1))
        pending_taken = set()
        pending_left = len(pending)
        pending_idx = 0
        retry_heap = []       # (due_monotonic, seq, mc)
        retry_seq = 0
        attempts = {}
        completed = set()
        watermark = start_mc - 1
        finalized = 0
        in_flight = {}
        last_demo_check = 0.0
        pause_until = 0.0     # no new SAFER dispatch while blocked
        census_rows = {}
        census_checked = set()
        census_skip_cache = {}
        census_futures = {}   # future -> batch list
        census_next = start_mc
        census_parallel = census_parallel_batches()
        provisional_shown = set()
        last_stats_persist = 0.0

        def apply_filters(rec):
            if rec.get("qualified"):
                if commodity and not carrier_matches_commodity(
                        rec.get("cargo_carried") or [], commodity):
                    rec["qualified"] = False
                    rec["status"] = "Skipped: Cargo mismatch"
                    rec["note"] = ("Does not haul %s" % commodity)
            if rec.get("qualified"):
                min_pu, max_pu = fleet
                if not _fleet_in_range(rec.get("power_units"),
                                       min_pu, max_pu):
                    if min_pu is not None and max_pu is not None:
                        rng = "%d to %d" % (min_pu, max_pu)
                    elif min_pu is not None:
                        rng = "at least %d" % min_pu
                    else:
                        rng = "at most %d" % max_pu
                    rec["qualified"] = False
                    rec["status"] = "Skipped: Fleet size"
                    rec["note"] = ("Fleet size %s power units is"
                                   " outside the %s range"
                                   % (rec.get("power_units")
                                      or "unknown", rng))
            return rec

        def prospective_watermark(extra_mcs):
            done = completed | set(extra_mcs)
            wm = watermark
            while wm + 1 in done:
                wm += 1
            return wm

        def mark_completed(mcs):
            nonlocal watermark, finalized
            for mc in mcs:
                completed.add(mc)
                finalized += 1
                provisional_shown.discard(mc)
            while watermark + 1 in completed:
                watermark += 1
                completed.discard(watermark)
            stats["provisional"] = len(provisional_shown)

        def schedule_retry(mc, rec, wait_s):
            """Put a failed MC back in the queue. It is never final."""
            nonlocal retry_seq
            due = time.monotonic() + max(0.0, wait_s)
            retry_seq += 1
            heapq.heappush(retry_heap, (due, retry_seq, mc))
            reason = _human_error_reason(rec)
            prov = None
            row = census_rows.get(mc)
            if row:
                prov = census_provisional_record(
                    mc, row, cargo_types, fleet=fleet,
                    commodity_keywords=commodity_keywords,
                    commodity=commodity)
            if prov is not None and mc not in provisional_shown:
                provisional_shown.add(mc)
                stats["provisional"] = len(provisional_shown)
                try:
                    with _DB_WRITE_LOCK:
                        _log_check(write_conn, user_id, scan_id, prov)
                        write_conn.commit()
                except Exception:
                    write_conn.rollback()
                    app.logger.exception(
                        "Scan %s: could not log provisional MC %s",
                        scan_id, mc)
            _pending_upsert(
                user_id, scan_id, "scan", "mc", mc,
                "Waiting for SAFER" if prov else "Retrying",
                reason, attempts.get(mc, 0),
                time.time() + max(0.0, wait_s),
                census_rec=prov, cargo_types=cargo_types,
                conn=write_conn)
            stats["retrying"] = len(retry_heap)
            stats["next_retry_at"] = time.time() + max(
                0.0, retry_heap[0][0] - time.monotonic())
            stats["waiting_message"] = (
                "SAFER is not answering right now, so this scan is "
                "waiting and trying again on its own. Nothing is "
                "lost. You can leave it running, or press Stop and "
                "resume later.")

        def finalize_batch(pairs):
            """Persist final results. Census skips arrive in batches
            and commit once. A write failure puts those MCs back in
            the retry queue instead of recording Errors, and the
            counters only move for results that were saved."""
            if not pairs:
                return
            pairs = [(mc, apply_filters(rec)) for mc, rec in pairs]
            wm = prospective_watermark([mc for mc, _r in pairs])
            if len(pairs) > 1 and all(
                    rec.get("census_prefilter") and not rec.get("qualified")
                    for _mc, rec in pairs):
                # Fast path for census skip batches. One executemany
                # per table and one counter update, instead of four
                # statements and a commit pattern per MC. Same rows,
                # same transaction, so Stop loses nothing saved.
                try:
                    with _DB_WRITE_LOCK:
                        write_conn.executemany(
                            "INSERT INTO scan_log (user_id, scan_id,"
                            " mc_number, status, entity, power_units,"
                            " cargo, checked_at, note)"
                            " VALUES (?,?,?,?,?,?,?,?,?)",
                            [(user_id, scan_id, rec["mc_number"],
                              rec["status"],
                              rec.get("entity_type") or "",
                              rec.get("power_units") or "",
                              ", ".join(rec.get("cargo_carried") or []),
                              now_time(), rec.get("note") or "")
                             for _mc, rec in pairs])
                        write_conn.executemany(
                            "INSERT INTO check_history (user_id,"
                            " mc_number, authority_status, checked_at)"
                            " VALUES (?,?,?,?)",
                            [(user_id, rec["mc_number"],
                              rec.get("authority_status") or "",
                              now_str()) for _mc, rec in pairs])
                        write_conn.executemany(
                            "DELETE FROM pending_checks WHERE user_id=?"
                            " AND source='scan' AND kind='mc'"
                            " AND identifier=?",
                            [(user_id, str(mc)) for mc, _r in pairs])
                        write_conn.execute(
                            "UPDATE scans SET"
                            " current_mc=MAX(COALESCE(current_mc,0),?),"
                            " checked=checked+?, not_found=not_found+?"
                            " WHERE id=?",
                            (wm, len(pairs),
                             sum(1 for _mc, rec in pairs
                                 if rec["status"] == "Not Found"),
                             scan_db_id))
                        write_conn.commit()
                except Exception:
                    write_conn.rollback()
                    for pair in pairs:
                        finalize_batch([pair])
                    return
                mark_completed([mc for mc, _r in pairs])
                return
            try:
                for _mc, rec in pairs:
                    _write_scan_result(user_id, scan_db_id, scan_id,
                                       rec, current_mc=wm,
                                       conn=write_conn, commit=False)
                with _DB_WRITE_LOCK:
                    write_conn.commit()
            except Exception:
                write_conn.rollback()
                if len(pairs) > 1:
                    # One bad row must not hold the whole batch.
                    for pair in pairs:
                        finalize_batch([pair])
                    return
                mc, rec = pairs[0]
                app.logger.exception(
                    "Scan %s: failed to write result for MC %s. "
                    "It stays in the retry queue.", scan_id, mc)
                schedule_retry(mc, {"note": "Could not save this check"},
                               _retry_backoff_seconds(
                                   attempts.get(mc, 1)))
                return
            mark_completed([mc for mc, _r in pairs])

        def census_skip_for(mc):
            if mc in census_skip_cache:
                return census_skip_cache[mc]
            row = census_rows.get(mc)
            if not row:
                return None
            rec = census_skip_record(
                mc, row, cargo_types, fleet=fleet,
                commodity_keywords=commodity_keywords,
                commodity=commodity)
            census_skip_cache[mc] = rec
            return rec

        def collect_census():
            nonlocal census_parallel
            done = [f for f in census_futures if f.done()]
            for fut in done:
                batch = census_futures.pop(fut)
                try:
                    rows = fut.result()
                except Exception:
                    app.logger.exception("Census pre-filter failed")
                    rows = None
                if rows is None:
                    # Census is unhappy. Slow the pipeline right
                    # down and let SAFER handle these MCs.
                    census_parallel = 1
                census_checked.update(batch)
                if rows:
                    census_rows.update(
                        {int(mc): row for mc, row in rows.items()})

        def submit_census_ahead():
            nonlocal census_next
            if not census_prefilter_enabled():
                return
            while (len(census_futures) < census_parallel
                   and census_next <= end_mc):
                batch_end = min(end_mc,
                                census_next + census_batch_size() - 1)
                batch = list(range(census_next, batch_end + 1))
                census_next = batch_end + 1
                fut = census_pool.submit(
                    _fetch_census_batch_cached, batch)
                census_futures[fut] = batch

        def census_ready(mc):
            return (not census_prefilter_enabled()
                    or mc in census_checked)

        def take_fresh(mc):
            nonlocal pending_left
            pending_taken.add(mc)
            pending_left -= 1
            return mc

        def fresh_window(limit=1000):
            nonlocal pending_idx
            while pending_idx < len(pending) and \
                    pending[pending_idx] in pending_taken:
                pending_idx += 1
            out = []
            for mc in pending[pending_idx:]:
                if mc in pending_taken:
                    continue
                out.append(mc)
                if len(out) >= limit:
                    break
            return out

        with concurrent.futures.ThreadPoolExecutor(
                max_workers=SCAN_WORKERS) as ex:
            while pending_left or retry_heap or in_flight:
                if stop.is_set():
                    break
                now = time.monotonic()
                if now - last_demo_check >= 5.0:
                    last_demo_check = now
                    if _demo_expired_for(user_id):
                        stop.set()
                        break
                collect_census()
                submit_census_ahead()

                # Census-proven skips finalize in batches and never
                # occupy a SAFER worker, even while SAFER is blocked.
                skip_pairs = []
                for mc in fresh_window(1000):
                    if len(skip_pairs) >= 100:
                        break
                    if not census_ready(mc):
                        continue
                    rec = census_skip_for(mc)
                    if rec is None:
                        continue
                    take_fresh(mc)
                    skip_pairs.append((mc, rec))
                if skip_pairs:
                    stats["census_skipped"] += len(skip_pairs)
                    finalize_batch(skip_pairs)
                    continue

                # Fill free SAFER workers. Due retries first, then
                # fresh MCs in range order. While SAFER is blocking
                # us, fresh dispatch pauses but census work above
                # keeps moving.
                if now >= pause_until:
                    while len(in_flight) < SCAN_WORKERS \
                            and not stop.is_set():
                        # Due retries and fresh MCs share the
                        # workers. Retries never starve the rest
                        # of the range, and fresh MCs never push a
                        # waiting MC to the back forever.
                        retry_due = bool(
                            retry_heap and retry_heap[0][0] <= now)
                        retry_running = sum(
                            1 for _m, is_retry in in_flight.values()
                            if is_retry)
                        fresh_mc = None
                        if pending_left:
                            for cand in fresh_window(1000):
                                if census_ready(cand) and \
                                        census_skip_for(cand) is None:
                                    fresh_mc = cand
                                    break
                        mc = None
                        is_retry = False
                        if retry_due and (
                                fresh_mc is None
                                or retry_running
                                < max(1, SCAN_WORKERS // 2)):
                            _due, _seq, mc = heapq.heappop(retry_heap)
                            stats["retrying"] = len(retry_heap)
                            is_retry = True
                        elif fresh_mc is not None:
                            # Census skips are never dispatched.
                            # The skip batch above finalizes them
                            # without a SAFER slot.
                            mc = take_fresh(fresh_mc)
                        elif retry_due:
                            _due, _seq, mc = heapq.heappop(retry_heap)
                            stats["retrying"] = len(retry_heap)
                            is_retry = True
                        else:
                            break
                        attempts[mc] = attempts.get(mc, 0) + 1
                        stats["safer_calls"] += 1
                        in_flight[ex.submit(
                            _safe_check_mc, mc, cargo_types)] = \
                            (mc, is_retry)

                if now - last_stats_persist >= 5.0:
                    last_stats_persist = now
                    stats["retrying"] = len(retry_heap)
                    if not retry_heap:
                        stats["waiting_message"] = ""
                    if retry_heap:
                        stats["next_retry_at"] = time.time() + max(
                            0.0, retry_heap[0][0] - now)
                    _persist_scan_stats(scan_db_id, stats,
                                        conn=write_conn)

                if not in_flight:
                    if not pending_left and not retry_heap:
                        break
                    # Wait for the next retry, the next census
                    # batch, or the end of the block pause. Wake
                    # often enough that Stop feels instant.
                    waits = [0.5]
                    if retry_heap:
                        waits.append(max(
                            0.01, retry_heap[0][0] - time.monotonic()))
                    if pause_until > time.monotonic():
                        waits.append(pause_until - time.monotonic())
                    stop.wait(timeout=min(waits))
                    continue
                done, _ = concurrent.futures.wait(
                    in_flight, timeout=0.25,
                    return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    mc, _is_retry = in_flight.pop(fut)
                    if stop.is_set():
                        continue  # discarded. Resume re-checks it.
                    rec = fut.result()
                    if rec.get("status") == "Error":
                        if rec.get("cooldown_rejected"):
                            # Never reached SAFER. Does not count as
                            # an attempt.
                            attempts[mc] = max(
                                0, attempts.get(mc, 1) - 1)
                            wait_s = _retry_pause_seconds(
                                attempts[mc] + 1)
                        elif _is_rate_limited(rec):
                            wait_s = _retry_pause_seconds(attempts[mc])
                            # Pause fresh dispatch only while every
                            # egress is cooling, so the whole range
                            # does not churn through instant
                            # rejections. One blocked IP must not
                            # stop checks through the others.
                            cooling = 0.0
                            try:
                                cooling = cooldown_remaining()
                            except Exception:
                                cooling = 0.0
                            if cooling > 0:
                                pause_until = max(
                                    pause_until,
                                    time.monotonic()
                                    + min(cooling, 60.0))
                        else:
                            wait_s = _retry_backoff_seconds(attempts[mc])
                        schedule_retry(mc, rec, wait_s)
                        continue
                    finalize_batch([(mc, rec)])
            for fut in in_flight:
                fut.cancel()
    except Exception:
        # An unexpected problem must never mark the scan Completed
        # while MCs are still unchecked. The scan pauses instead,
        # the reason is saved in plain words, and Resume picks the
        # rest up from the watermark. Waiting MCs stay in the
        # pending queue.
        app.logger.exception("Scan %s stopped on an unexpected "
                             "problem", scan_id)
        _sentry_capture(sys.exc_info()[1], context="scan")
        scan_error = ("The scan hit an unexpected problem and "
                      "paused. No MCs were lost. Press Resume Scan "
                      "to carry on from where it stopped.")
        stop.set()
    finally:
        census_pool.shutdown(wait=False, cancel_futures=True)
        duration = int(time.time() - started)
        if scan_error:
            status = "Paused"
        else:
            status = "Stopped" if stop.is_set() else "Completed"
        if status == "Completed":
            stats["retrying"] = 0
            stats["provisional"] = 0
            stats["next_retry_at"] = 0.0
        else:
            # Unfinished MCs are waiting, not errors. Resume picks
            # them up from the watermark.
            stats["retrying"] = max(
                stats.get("retrying", 0),
                (end_mc - start_mc + 1) - finalized
                if "finalized" in locals() else 0)
        try:
            _persist_scan_stats(scan_db_id, stats, conn=write_conn)
            with _DB_WRITE_LOCK:
                write_conn.execute(
                    "UPDATE scans SET status=?, finished_at=?,"
                    " duration_seconds=?, error_message=? WHERE id=?",
                    (status, now_str(), duration,
                     scan_error or None, scan_db_id))
                write_conn.commit()
        finally:
            write_conn.close()
        RUNNING_SCANS.pop(user_id, None)
        _release_scan_slot()
        _prune_old_logs()
        # Old error MCs recheck themselves in the background. A
        # stopped scan's own waiting MCs stay paused for Resume.
        _start_auto_recheck(
            user_id, exclude_scan_id=scan_id if stop.is_set() else None)


def _write_motus_result(user_id, run_db_id, kind, usdot, rec,
                        conn=None, commit=True):
    """Persist one finished Motus/Register check (same pattern as scans).
    A failed check never lands here. It stays in the retry queue."""
    if rec.get("status") == "Error":
        raise ValueError("Error results stay in the retry queue")
    source = "motus" if kind == "motus" else "register"
    with _DB_WRITE_LOCK:
        own_conn = conn is None
        if own_conn:
            conn = store.connect()
        try:
            _log_check(conn, user_id, "motus-%s" % run_db_id, rec)
            if rec["qualified"]:
                # Dedupe, same as _write_scan_result (user+MC+source).
                # Upsert, same as _write_scan_result.
                row = conn.execute(
                    "SELECT id FROM carriers WHERE user_id=? AND mc_number=?"
                    " AND source=? LIMIT 1",
                    (user_id, rec["mc_number"], source)).fetchone()
                vals = ("motus-%s" % run_db_id,
                        rec.get("usdot_number") or usdot,
                        rec.get("legal_name") or "",
                        rec.get("dba_name") or "",
                        rec.get("entity_type") or "",
                        rec.get("authority_status") or "",
                        json.dumps(rec.get("cargo_carried") or []),
                        json.dumps(rec.get("cargo_categories") or []),
                        rec.get("address_line1") or "", rec.get("city") or "",
                        rec.get("state") or "", rec.get("phone") or "",
                        rec.get("power_units") or "", now_str())
                if row:
                    conn.execute(
                        "UPDATE carriers SET scan_id=?, usdot_number=?,"
                        " legal_name=?, dba_name=?, entity_type=?,"
                        " authority_status=?, cargo_carried=?,"
                        " cargo_categories=?, address_line1=?, city=?,"
                        " state=?, phone=?, power_units=?, checked_at=?"
                        " WHERE id=?", vals + (row["id"],))
                else:
                    conn.execute(
                        "INSERT INTO carriers (user_id, scan_id, source, mc_number,"
                        " usdot_number, legal_name, dba_name, entity_type,"
                        " authority_status, cargo_carried, cargo_categories,"
                        " address_line1, city, state, phone, power_units, checked_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (user_id, "motus-%s" % run_db_id, source,
                         rec["mc_number"]) + vals[1:])
            conn.execute(
                "DELETE FROM pending_checks WHERE user_id=?"
                " AND source=? AND kind='usdot' AND identifier=?",
                (user_id, source, str(usdot)))
            conn.execute(
                "UPDATE motus_runs SET checked=checked+1,"
                " qualified=qualified+? WHERE id=?",
                (1 if rec["qualified"] else 0, run_db_id))
            if commit:
                conn.commit()
        finally:
            if own_conn:
                conn.close()


def run_motus(user_id, run_db_id, kind, usdots, cargo_types):
    """Background thread: check a pasted list of USDOTs against SAFER.

    Same engine as run_scan. A failed check waits in the retry
    queue with a growing wait and is tried again until SAFER
    answers or the user stops the run. No final Errors. Counters
    move only on final results."""
    entry = RUNNING_MOTUS[user_id]
    stop = entry["stop"]
    source = "motus" if kind == "motus" else "register"
    stats = {"safer_calls": 0, "retrying": 0, "next_retry_at": 0.0,
             "started_at": time.time()}
    entry["stats"] = stats
    run_error = ""
    write_conn = store.connect()
    try:
        pending = deque(enumerate(usdots))
        retry_heap = []
        retry_seq = 0
        attempts = {}
        pause_until = 0.0
        in_flight = {}

        def schedule_retry(idx, usdot, rec, wait_s):
            nonlocal retry_seq
            retry_seq += 1
            heapq.heappush(
                retry_heap,
                (time.monotonic() + max(0.0, wait_s), retry_seq,
                 idx, usdot))
            _pending_upsert(
                user_id, "motus-%s" % run_db_id, source, "usdot",
                usdot, "Retrying", _human_error_reason(rec),
                attempts.get(idx, 0), time.time() + max(0.0, wait_s),
                cargo_types=cargo_types, conn=write_conn)
            stats["retrying"] = len(retry_heap)
            stats["next_retry_at"] = time.time() + max(
                0.0, retry_heap[0][0] - time.monotonic())

        with concurrent.futures.ThreadPoolExecutor(
                max_workers=SCAN_WORKERS) as ex:
            while pending or retry_heap or in_flight:
                if stop.is_set():
                    break
                now = time.monotonic()
                if now >= pause_until:
                    while len(in_flight) < SCAN_WORKERS \
                            and not stop.is_set():
                        if retry_heap and retry_heap[0][0] <= now:
                            _due, _seq, idx, usdot = \
                                heapq.heappop(retry_heap)
                            stats["retrying"] = len(retry_heap)
                        elif pending:
                            idx, usdot = pending.popleft()
                        else:
                            break
                        attempts[idx] = attempts.get(idx, 0) + 1
                        stats["safer_calls"] += 1
                        in_flight[ex.submit(
                            _safe_check_usdot, usdot,
                            cargo_types)] = (idx, usdot)
                if not in_flight:
                    if not pending and not retry_heap:
                        break
                    waits = [0.5]
                    if retry_heap:
                        waits.append(max(
                            0.01, retry_heap[0][0] - time.monotonic()))
                    if pause_until > time.monotonic():
                        waits.append(pause_until - time.monotonic())
                    stop.wait(timeout=min(waits))
                    continue
                done, _ = concurrent.futures.wait(
                    in_flight, timeout=0.25,
                    return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    idx, usdot = in_flight.pop(fut)
                    if stop.is_set():
                        continue
                    rec = fut.result()
                    if rec.get("status") == "Error":
                        if rec.get("cooldown_rejected"):
                            attempts[idx] = max(
                                0, attempts.get(idx, 1) - 1)
                            wait_s = _retry_pause_seconds(
                                attempts[idx] + 1)
                        elif _is_rate_limited(rec):
                            wait_s = _retry_pause_seconds(attempts[idx])
                            cooling = 0.0
                            try:
                                cooling = cooldown_remaining()
                            except Exception:
                                cooling = 0.0
                            if cooling > 0:
                                pause_until = max(
                                    pause_until,
                                    time.monotonic()
                                    + min(cooling, 60.0))
                        else:
                            wait_s = _retry_backoff_seconds(attempts[idx])
                        schedule_retry(idx, usdot, rec, wait_s)
                        continue
                    try:
                        _write_motus_result(user_id, run_db_id, kind,
                                            usdot, rec, conn=write_conn)
                    except Exception:
                        write_conn.rollback()
                        app.logger.exception(
                            "Motus run %s: failed to write USDOT %s. "
                            "It stays in the retry queue.",
                            run_db_id, usdot)
                        schedule_retry(
                            idx, usdot,
                            {"note": "Could not save this check"},
                            _retry_backoff_seconds(attempts.get(idx, 1)))
            for fut in in_flight:
                fut.cancel()
    except Exception:
        app.logger.exception("Motus run %s stopped on an unexpected "
                             "problem", run_db_id)
        _sentry_capture(sys.exc_info()[1], context="motus")
        run_error = ("This run hit an unexpected problem and "
                     "paused. No checks were lost. The waiting "
                     "checks will be tried again on their own.")
        stop.set()
    finally:
        status = "Paused" if run_error else (
            "Stopped" if stop.is_set() else "Completed")
        if status == "Completed":
            stats["retrying"] = 0
            stats["next_retry_at"] = 0.0
        try:
            with _DB_WRITE_LOCK:
                write_conn.execute(
                    "UPDATE motus_runs SET status=?, finished_at=?,"
                    " safer_calls=?, retrying=?, error_message=?"
                    " WHERE id=?",
                    (status, now_str(), stats["safer_calls"],
                     stats["retrying"], run_error or None, run_db_id))
                write_conn.commit()
        finally:
            write_conn.close()
        RUNNING_MOTUS.pop(user_id, None)
        _release_scan_slot()
        _prune_old_logs()
        _start_auto_recheck(
            user_id,
            exclude_scan_id=("motus-%s" % run_db_id)
            if stop.is_set() else None)


# --- automatic recheck of waiting checks -----------------------------------
# Old error MCs and any waiting check outside a running scan are
# rechecked here in batches. The user never has to press Retry.
# Census goes first for MC rows, so proven skips clear without a
# SAFER call and matching carriers show their Census facts while
# SAFER confirmation is pending. Failures wait longer each time
# and stay in the queue. Nothing here becomes a final Error.
_AUTO_RECHECK = {}   # user_id -> {"thread": Thread, "exclude": scan_id}
_AUTO_RECHECK_LOCK = threading.Lock()


def _queue_legacy_errors(user_id):
    """Move old error_mcs rows into the pending queue. Returns how
    many were moved. Safe to call on every errors page load."""
    moved = 0
    try:
        cargo = selected_cargo(get_settings(user_id))
        with _DB_WRITE_LOCK:
            conn = store.connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM error_mcs WHERE user_id=?",
                    (user_id,)).fetchall()
                for row in rows:
                    reason = _human_error_reason(
                        {"note": row["error"] or ""})
                    conn.execute(
                        "INSERT INTO pending_checks (user_id, scan_id,"
                        " source, kind, identifier, status, reason,"
                        " attempts, next_retry_at, census_json,"
                        " cargo_types, created_at, updated_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
                        " ON CONFLICT(user_id, source, kind, identifier)"
                        " DO UPDATE SET next_retry_at=0,"
                        " updated_at=excluded.updated_at",
                        (user_id, row["scan_id"],
                         row["source"] or "scan", "mc",
                         str(row["mc_number"]), "Retrying", reason, 0,
                         0, None, json.dumps(list(cargo)),
                         row["checked_at"] or now_str(), now_str()))
                    moved += 1
                if rows:
                    conn.execute(
                        "DELETE FROM error_mcs WHERE user_id=?",
                        (user_id,))
                conn.commit()
            finally:
                conn.close()
    except Exception:
        app.logger.exception("Could not queue old error MCs")
    return moved


def _finalize_pending_result(user_id, row, rec):
    """SAFER finally answered a waiting check. Save the carrier when
    qualified, log the result and clear the pending row."""
    source = row["source"] or "scan"
    with _DB_WRITE_LOCK:
        conn = store.connect()
        try:
            _log_check(conn, user_id, row["scan_id"] or "recheck", rec)
            if rec.get("qualified"):
                existing = conn.execute(
                    "SELECT id FROM carriers WHERE user_id=?"
                    " AND mc_number=? AND source=? LIMIT 1",
                    (user_id, rec["mc_number"], source)).fetchone()
                vals = (row["scan_id"], rec.get("usdot_number") or "",
                        rec.get("legal_name") or "",
                        rec.get("dba_name") or "",
                        rec.get("entity_type") or "",
                        rec.get("authority_status") or "",
                        json.dumps(rec.get("cargo_carried") or []),
                        json.dumps(rec.get("cargo_categories") or []),
                        rec.get("address_line1") or "",
                        rec.get("city") or "", rec.get("state") or "",
                        rec.get("phone") or "",
                        rec.get("power_units") or "", now_str())
                if existing:
                    conn.execute(
                        "UPDATE carriers SET scan_id=?, usdot_number=?,"
                        " legal_name=?, dba_name=?, entity_type=?,"
                        " authority_status=?, cargo_carried=?,"
                        " cargo_categories=?, address_line1=?, city=?,"
                        " state=?, phone=?, power_units=?, checked_at=?"
                        " WHERE id=?", vals + (existing["id"],))
                else:
                    conn.execute(
                        "INSERT INTO carriers (user_id, scan_id, source,"
                        " mc_number, usdot_number, legal_name, dba_name,"
                        " entity_type, authority_status, cargo_carried,"
                        " cargo_categories, address_line1, city, state,"
                        " phone, power_units, checked_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (user_id, row["scan_id"], source,
                         rec["mc_number"]) + vals[1:])
            conn.execute("DELETE FROM pending_checks WHERE id=?",
                         (row["id"],))
            # An old scan counted this MC as an error. It is not one
            # any more, so the history count comes back down.
            if row["scan_id"]:
                conn.execute(
                    "UPDATE scans SET errors=MAX(0, errors-1)"
                    " WHERE user_id=? AND scan_id=? AND errors>0",
                    (user_id, row["scan_id"]))
            conn.commit()
        finally:
            conn.close()


def _auto_recheck_loop(user_id, exclude_scan_id):
    try:
        while True:
            if _demo_expired_for(user_id):
                break
            conn = store.connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM pending_checks WHERE user_id=?"
                    " AND (scan_id IS NULL OR scan_id<>?)"
                    " ORDER BY next_retry_at LIMIT 250",
                    (user_id, exclude_scan_id or "")).fetchall()
            finally:
                conn.close()
            if not rows:
                break
            now = time.time()
            due = [dict(r) for r in rows if r["next_retry_at"] <= now]
            if not due:
                wait_s = min(30.0, max(
                    0.05, min(r["next_retry_at"] for r in rows) - now))
                time.sleep(wait_s)
                continue
            # Census first for MC rows, one batch query.
            census_rows = {}
            mc_rows = [r for r in due if r["kind"] == "mc"]
            if mc_rows and census_prefilter_enabled():
                try:
                    fetched = _fetch_census_batch_cached(
                        [int(r["identifier"]) for r in mc_rows
                         if str(r["identifier"]).isdigit()])
                except Exception:
                    fetched = None
                if fetched:
                    census_rows = fetched
            to_check = []
            for row in due:
                try:
                    cargo = tuple(json.loads(row["cargo_types"] or "[]")) \
                        or selected_cargo(get_settings(user_id))
                except (TypeError, ValueError):
                    cargo = selected_cargo(get_settings(user_id))
                row["_cargo"] = cargo
                census_row = census_rows.get(str(row["identifier"]))
                if census_row:
                    skip = census_skip_record(
                        row["identifier"], census_row, cargo)
                    if skip is not None:
                        _finalize_pending_result(user_id, row, skip)
                        continue
                    prov = census_provisional_record(
                        row["identifier"], census_row, cargo)
                    if prov is not None:
                        _pending_upsert(
                            user_id, row["scan_id"], row["source"],
                            row["kind"], row["identifier"],
                            "Waiting for SAFER",
                            row["reason"] or _human_error_reason({}),
                            row["attempts"], row["next_retry_at"],
                            census_rec=prov, cargo_types=cargo)
                to_check.append(row)
            if not to_check:
                continue
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(SCAN_WORKERS, len(to_check))) as ex:
                futs = {}
                for row in to_check:
                    if row["kind"] == "usdot":
                        fut = ex.submit(_safe_check_usdot,
                                        row["identifier"], row["_cargo"])
                    else:
                        fut = ex.submit(_safe_check_mc,
                                        int(row["identifier"])
                                        if str(row["identifier"]).isdigit()
                                        else row["identifier"],
                                        row["_cargo"])
                    futs[fut] = row
                for fut in concurrent.futures.as_completed(futs):
                    row = futs[fut]
                    rec = fut.result()
                    if rec.get("status") == "Error":
                        attempts = (row["attempts"] or 0) + (
                            0 if rec.get("cooldown_rejected") else 1)
                        wait_s = _retry_pause_seconds(
                            max(1, attempts)) \
                            if _is_rate_limited(rec) else \
                            _retry_backoff_seconds(max(1, attempts))
                        prov = None
                        try:
                            prov = json.loads(row["census_json"] or "null")
                        except (TypeError, ValueError):
                            prov = None
                        _pending_upsert(
                            user_id, row["scan_id"], row["source"],
                            row["kind"], row["identifier"],
                            "Waiting for SAFER" if prov else "Retrying",
                            _human_error_reason(rec), attempts,
                            time.time() + wait_s, census_rec=prov,
                            cargo_types=row["_cargo"])
                    else:
                        _finalize_pending_result(user_id, row, rec)
    except Exception:
        app.logger.exception("Auto recheck failed for user %s", user_id)
    finally:
        with _AUTO_RECHECK_LOCK:
            _AUTO_RECHECK.pop(user_id, None)


def _start_auto_recheck(user_id, exclude_scan_id=None):
    """Queue old errors and start the background recheck if there
    is anything waiting. Returns True when a worker is running."""
    _queue_legacy_errors(user_id)
    if os.environ.get("ROAD_AUTO_RECHECK", "1").strip() == "0":
        return False
    with _AUTO_RECHECK_LOCK:
        if user_id in _AUTO_RECHECK:
            return True
    conn = store.connect()
    try:
        waiting = conn.execute(
            "SELECT COUNT(*) FROM pending_checks WHERE user_id=?"
            " AND (scan_id IS NULL OR scan_id<>?)",
            (user_id, exclude_scan_id or "")).fetchone()[0]
    finally:
        conn.close()
    if not waiting:
        return False
    with _AUTO_RECHECK_LOCK:
        if user_id in _AUTO_RECHECK:
            return True
        t = threading.Thread(target=_auto_recheck_loop,
                             args=(user_id, exclude_scan_id),
                             daemon=True)
        _AUTO_RECHECK[user_id] = {"thread": t,
                                  "exclude": exclude_scan_id}
        t.start()
    return True


# ---------------------------------------------------------------- auth pages

@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/setup", methods=["GET", "POST"])
def setup():
    """Create the first admin account. Only reachable while no
    admin exists. The guard above sends every first visit here,
    and this route checks again inside the write transaction, so
    two setup submits at the same moment still create only one
    admin. Once an admin exists, this page only redirects away."""
    if _admin_exists():
        if current_user():
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))
    error = ""
    email = ""
    if request.method == "POST":
        # Same attempt budget as login, so the setup form cannot be
        # hammered while it is open.
        if _rate_limited(("setup", request.remote_addr), 5, 60) or \
                _rate_limited(("setup-h", request.remote_addr), 20, 3600):
            error = "Too many attempts from this address. Try again later."
            return render_template("setup.html", error=error,
                                   email=email), 429
        email = (request.form.get("email") or "").strip().lower()[:254]
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""
        if not email or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
                                     email):
            error = "Enter a valid email address."
        elif len(password) < MIN_PASSWORD_LEN or len(password) > 128:
            error = ("Password must be %d to 128 characters."
                     % MIN_PASSWORD_LEN)
        elif password != confirm:
            error = "The two passwords do not match. Type them again."
        else:
            conn = store.connect()
            try:
                # BEGIN IMMEDIATE takes the write lock before the
                # admin check, so a second setup submit waits here
                # and then sees the admin the first one created.
                conn.execute("BEGIN IMMEDIATE")
                if conn.execute(
                        "SELECT id FROM users WHERE is_admin=1 LIMIT 1"
                ).fetchone():
                    conn.rollback()
                    return redirect(url_for("login"))
                if conn.execute("SELECT id FROM users WHERE email=?",
                                (email,)).fetchone():
                    conn.rollback()
                    error = ("An account with this email already exists. "
                             "Use a different email for the admin.")
                    return render_template("setup.html", error=error,
                                           email=email)
                username = (email.split("@")[0] or "admin")[:50]
                base, n = username, 1
                while conn.execute(
                        "SELECT id FROM users WHERE username=?",
                        (username,)).fetchone():
                    n += 1
                    username = "%s%d" % (base, n)
                conn.execute(
                    "INSERT INTO users (email, username, password_hash,"
                    " is_admin, created_at) VALUES (?,?,?,?,?)",
                    (email, username, generate_password_hash(password), 1,
                     now_str()))
                user = conn.execute(
                    "SELECT * FROM users WHERE email=?",
                    (email,)).fetchone()
                conn.execute(
                    "INSERT INTO login_events (user_id, identifier,"
                    " success, ip, created_at) VALUES (?,?,?,?,?)",
                    (user["id"], email, 1, request.remote_addr, now_str()))
                conn.commit()
            finally:
                conn.close()
            _log_admin_action(None, user["id"], "setup_admin_created")
            _login_user(user, True)
            flash("Your admin account is ready. Welcome to RoadxSolutions.")
            return redirect(url_for("dashboard"))
    return render_template("setup.html", error=error, email=email)


# ---------------------------------------------------------------- public search

def _digits(s):
    return re.sub(r"\D", "", s or "")


def _like_escape(s):
    """Escape LIKE wildcards so a search for %, _ or backslash matches
    those literal characters instead of acting as a wildcard."""
    return (s or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _safer_url(param, value):
    """Link to verify one record directly on the FMCSA SAFER website."""
    return ("https://safer.fmcsa.dot.gov/query.asp?searchtype=ANY"
            "&query_type=queryCarrierSnapshot&query_param=%s"
            "&query_string=%s" % (param, value))


def _detail_result(rec, param, with_inspections=True):
    """Wrap a classified SAFER record for the search page.

    with_inspections=False skips the FMCSA SMS lookup (the ambiguous
    choice page builds two detail results but renders neither box, so
    it must not pay for two SMS fetches).
    """
    value = rec.get("mc_number") if param == "MC_MX" else (
        rec.get("usdot_number") or rec.get("mc_number"))
    dot = rec.get("usdot_number") or ""
    # Officer (Census) and inspections (SMS) are independent calls.     # run them in parallel; sequential they stacked two network waits
    # on every detail view. Inspections: detail page only, never
    # during scans; a failed/slow fetch returns None (no box shown).
    want_officer = bool(dot and not rec.get("owner_officer"))
    want_inspections = bool(with_inspections and dot)
    if want_officer and want_inspections:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            officer_fut = pool.submit(fetch_company_officer, dot)
            inspections_fut = pool.submit(fetch_inspections, dot)
            rec["owner_officer"] = officer_fut.result()
            rec["inspections"] = inspections_fut.result()
    elif want_officer:
        rec["owner_officer"] = fetch_company_officer(dot)
        rec["inspections"] = None
    elif want_inspections:
        rec["inspections"] = fetch_inspections(dot)
    else:
        rec["inspections"] = None
    # When this SAFER snapshot was checked (UTC). Shown as "Last updated"
    # on the detail page so a caller can see how fresh the data is.
    rec["checked_at"] = datetime.now(timezone.utc).strftime("%d %b %Y, %I:%M %p UTC")
    # Cargo-based estimate of the carrier's truck types (SAFER records
    # no truck type). Shown in the "Expected Truck" box on the detail.
    # A BROKER, or a carrier with 0 power units, has no trucks to
    # estimate from: the cargo vote would list up to 10 truck types
    # and mislead a caller, so show "Not enough info" instead.
    trucks = expected_trucks(rec.get("cargo_carried"))
    entity = (rec.get("entity_type") or "").upper()
    try:
        pu = int(str(rec.get("power_units") or "").strip())
    except (TypeError, ValueError):
        pu = None
    if "BROKER" in entity or pu == 0:
        trucks = []
    rec["expected_trucks"] = trucks
    return {"kind": "detail", "rec": rec,
            "safer_url": _safer_url(param, value or "")}


def _local_carriers_by_phone(digits, user_id=None):
    """Saved carriers of THIS user whose phone contains these digits
    (any format). Anonymous visitors get nothing. Saved carriers
    belong to the user who checked them, never to the public."""
    if len(digits) < 7 or not user_id:
        return []
    conn = store.connect()
    try:
        rows = conn.execute(
            "SELECT * FROM carriers WHERE user_id=? AND phone IS NOT NULL AND phone != ''"
            " ORDER BY checked_at DESC LIMIT 500", (user_id,)).fetchall()
    finally:
        conn.close()
    out, seen = [], set()
    for row in rows:
        d = dict(row)
        if digits in _digits(d.get("phone")) and d["mc_number"] not in seen:
            seen.add(d["mc_number"])
            out.append(carrier_dict(d))
    return out


def _local_carriers_by_name(q, user_id=None):
    """Saved carriers of THIS user whose legal or DBA name contains q.
    Anonymous visitors get nothing (see _local_carriers_by_phone)."""
    if not user_id:
        return []
    conn = store.connect()
    try:
        rows = conn.execute(
            "SELECT * FROM carriers WHERE user_id=? AND"
            " (legal_name LIKE ? ESCAPE '\\' OR dba_name LIKE ? ESCAPE '\\')"
            " ORDER BY checked_at DESC LIMIT 50",
            (user_id, "%" + _like_escape(q) + "%",
             "%" + _like_escape(q) + "%")).fetchall()
    finally:
        conn.close()
    out, seen = [], set()
    for row in rows:
        d = dict(row)
        if d["mc_number"] not in seen:
            seen.add(d["mc_number"])
            out.append(carrier_dict(d))
    return out


def _name_search(q, user_id=None):
    """Company-name search: live SAFER keyword matches first, the
    user's OWN saved carriers as a fallback when SAFER finds nobody
    (or is unreachable). Anonymous visitors never see saved carriers."""
    matches, err = search_by_name(q, direct_first=True)
    if err:
        app.logger.exception("SAFER name search failed for %r", q)
        rows = _local_carriers_by_name(q, user_id)
        if rows:
            return {"kind": "local_matches", "rows": rows,
                    "heading": "Saved carriers matching this name",
                    "note": "Live SAFER name search is unavailable right now. Showing carriers we already checked."}
        return {"kind": "message",
                "text": "SAFER name search is unavailable right now. Try an MC or USDOT number instead."}
    if not matches:
        rows = _local_carriers_by_name(q, user_id)
        if rows:
            return {"kind": "local_matches", "rows": rows,
                    "heading": "No live SAFER match. Saved carriers matching this name"}
        return {"kind": "message",
                "text": "No carrier named \u201c%s\u201d found on SAFER, and none in our checked carriers either. Check the spelling or search by MC / USDOT." % q}
    if len(matches) == 1:
        rec = check_usdot(matches[0]["usdot"], ("general", "fresh", "reefer"),
                          direct_first=True)
        res = _detail_result(rec, "USDOT")
        res["matched"] = matches[0]
        return res
    return {"kind": "name_matches", "matches": matches,
            "total": len(matches)}


def _run_carrier_search(q, stype, user_id=None):
    """Run a public carrier search. Result kinds: detail | ambiguous |
    name_matches | local_matches | message. Live SAFER lookups are
    public; saved-carrier fallbacks are scoped to the logged-in user
    (user_id=None -> no saved carriers at all)."""
    if stype == "mc":
        return _detail_result(check_mc(q, ("general", "fresh", "reefer"),
                                       direct_first=True), "MC_MX")
    if stype == "usdot":
        return _detail_result(check_usdot(q, ("general", "fresh", "reefer"),
                                          direct_first=True), "USDOT")
    if stype == "phone":
        digits = _digits(q)
        if len(digits) == 11 and digits.startswith("1"):
            digits = digits[1:]
        rows = _local_carriers_by_phone(digits, user_id)
        if rows:
            return {"kind": "local_matches", "rows": rows,
                    "heading": "Saved carriers with this phone number"}
        if not user_id:
            return {"kind": "message",
                    "text": "Phone search looks through saved carriers. Sign in to search yours, or search by MC or USDOT for a live SAFER check."}
        return {"kind": "message",
                "text": "No carrier with this phone number in our checked carriers yet. Search by MC or USDOT for a live SAFER check."}
    if stype == "email":
        # The app stores no carrier email addresses, so there is nothing
        # to match an email against.
        return {"kind": "message",
                "text": "We don't store carrier email addresses, so there's nothing to match an email against. Search by MC, USDOT or company name instead."}
    if stype == "name":
        return _name_search(q, user_id)
    # auto-detect
    if "@" in q:
        return _run_carrier_search(q, "email", user_id)
    stripped = q.strip()
    digits = _digits(q)
    if stripped.isdigit() and len(stripped) <= 8:
        # Could be a USDOT or an MC. Check both, like CarrierChk does.
        # A record only counts as a real alternative when SAFER returns a
        # usable carrier (an inactive record has no name. It is not a
        # second carrier, just a stale number).
        dot = check_usdot(stripped, ("general", "fresh", "reefer"),
                          direct_first=True)
        mc = check_mc(stripped, ("general", "fresh", "reefer"),
                      direct_first=True)

        def _usable(rec):
            return bool(rec.get("found")) and not rec.get("fetch_error") \
                and bool(rec.get("legal_name"))

        dot_usable, mc_usable = _usable(dot), _usable(mc)
        if dot_usable and mc_usable:
            return {"kind": "ambiguous", "number": stripped,
                    "dot": _detail_result(dot, "USDOT", with_inspections=False),
                    "mc": _detail_result(mc, "MC_MX", with_inspections=False)}
        if dot_usable:
            return _detail_result(dot, "USDOT")
        if mc_usable:
            return _detail_result(mc, "MC_MX")
        # Neither is a live carrier: show whichever record exists at all
        # (e.g. an inactive one), MC first, else the DOT record.
        if mc.get("found") and not mc.get("fetch_error"):
            return _detail_result(mc, "MC_MX")
        return _detail_result(dot, "USDOT")
    if digits and (len(digits) == 10 or (len(digits) == 11 and digits.startswith("1"))):
        return _run_carrier_search(q, "phone", user_id)
    if stripped.isdigit():
        return _run_carrier_search(stripped, "mc", user_id)
    return _name_search(q, user_id)


BULK_MAX_LINES = 50

# Bulk deadline: a 50-line bulk run can otherwise exceed the 120 s
# gunicorn worker timeout (worst case ~200 s: an auto-detect line costs
# up to ~40 s when SAFER is slow) and die with no results at all. The
# wait is capped at ROAD_BULK_DEADLINE_SECONDS (default 75 s. Safely
# under the 120 s timeout); lines still running at the deadline come
# back as "Not checked" rows and the result is flagged partial, so the
# user sees what finished and what to retry instead of a bare 500.
try:
    BULK_DEADLINE_SECONDS = float(
        os.environ.get("ROAD_BULK_DEADLINE_SECONDS", "75"))
except (TypeError, ValueError):
    BULK_DEADLINE_SECONDS = 75.0
BULK_DEADLINE_SECONDS = min(max(BULK_DEADLINE_SECONDS, 5.0), 110.0)


def _bulk_row(input_text, kind, rec):
    status = rec.get("status") or ""
    note = rec.get("note") or ""
    if status == "Error":
        # Bulk lines never end as a final Error. SAFER could not
        # answer this time, so the line waits and the user is told
        # plainly to try it again in a bit.
        status = "Waiting for SAFER"
        note = _human_error_reason(rec)
    return {"input": input_text, "kind": kind,
            "mc_number": rec.get("mc_number") or "",
            "usdot_number": rec.get("usdot_number") or "",
            "legal_name": rec.get("legal_name") or "",
            "city": rec.get("city") or "", "state": rec.get("state") or "",
            "phone": rec.get("phone") or "",
            "status": status,
            "authority_status": rec.get("authority_status") or "",
            "cargo": ", ".join(rec.get("cargo_carried") or []),
            "qualified": bool(rec.get("qualified")),
            "note": note}


def _bulk_census_maps(lines):
    """Census identity maps for a bulk list, fetched in two queries.

    Returns (mc_rows, dot_rows). Either map is None when census is
    off or failed, and bulk then checks the old way. With the maps,
    a bare number needs only the SAFER calls census proves exist:
    one call when the MC and USDOT are the same carrier, and no
    call at all for an identity census proves is inactive."""
    mc_numbers, dot_numbers = [], []
    for line in lines:
        s = line.strip()
        m = re.match(r"^(mc|dot|usdot)[\s\-#]*(\d+)\s*$", s, re.I)
        if m:
            if m.group(1).lower() == "mc":
                mc_numbers.append(m.group(2))
            else:
                dot_numbers.append(m.group(2))
        elif s.isdigit() and len(s) <= 8:
            mc_numbers.append(s)
            dot_numbers.append(s)
    mc_rows = dot_rows = None
    try:
        if mc_numbers:
            mc_rows = _fetch_census_batch_cached(
                [int(n) for n in mc_numbers])
    except Exception:
        mc_rows = None
    try:
        if dot_numbers:
            dot_rows = fetch_census_by_dot(dot_numbers)
    except Exception:
        dot_rows = None
    return mc_rows, dot_rows


def _bulk_line_check(line, mc_rows=None, dot_rows=None):
    """Check one bulk line. Returns row dicts (usually one; two when the
    number is both a live USDOT and a live MC for different carriers)."""
    cargo = ("general", "fresh", "reefer")
    s = line.strip()
    m = re.match(r"^(mc|dot|usdot)[\s\-#]*(\d+)\s*$", s, re.I)
    if m:
        kind, num = m.group(1).lower(), m.group(2)
        if kind == "mc":
            row = (mc_rows or {}).get(str(int(num)))
            if row:
                skip = census_skip_record(num, row, cargo)
                if skip is not None:
                    return [_bulk_row(s, "MC", skip)]
            return [_bulk_row(s, "MC", check_mc(num, cargo))]
        row = (dot_rows or {}).get(str(int(num)))
        if row:
            mcs = census_row_mc_numbers(row)
            skip = census_skip_record(mcs[0] if mcs else num, row, cargo)
            if skip is not None:
                skip["usdot_number"] = str(int(num))
                if not mcs:
                    skip["mc_number"] = ""
                return [_bulk_row(s, "USDOT", skip)]
        return [_bulk_row(s, "USDOT", check_usdot(num, cargo))]
    digits = _digits(s)
    if not digits or not digits.isdigit() or len(digits) > 8:
        return [{"input": s, "kind": "Unknown", "mc_number": "",
                 "usdot_number": "", "legal_name": "", "city": "",
                 "state": "", "phone": "", "status": "Invalid number",
                 "authority_status": "", "cargo": "", "qualified": False,
                 "note": "Not a valid MC or DOT number. One number per line."}]
    num = str(int(digits))
    mc_row = (mc_rows or {}).get(num)
    dot_row = (dot_rows or {}).get(num)
    if mc_rows is not None or dot_rows is not None:
        # Census answered. Trust its identity map: only check the
        # identities it proves exist. When both are the same
        # carrier, one SAFER call answers both.
        if mc_row and dot_row:
            same = str(mc_row.get("dot_number") or "").lstrip("0") == num \
                or num in census_row_mc_numbers(dot_row)
            if same:
                skip = census_skip_record(num, mc_row, cargo)
                if skip is not None:
                    return [_bulk_row(s, "MC", skip)]
                return [_bulk_row(s, "MC", check_mc(num, cargo))]
            rows = []
            skip = census_skip_record(num, mc_row, cargo)
            rows.append(_bulk_row(s, "MC", skip or check_mc(num, cargo)))
            mcs = census_row_mc_numbers(dot_row)
            skip = census_skip_record(mcs[0] if mcs else num,
                                      dot_row, cargo)
            if skip is not None:
                skip["usdot_number"] = num
                rows.append(_bulk_row(s, "USDOT", skip))
            else:
                rows.append(_bulk_row(s, "USDOT",
                                      check_usdot(num, cargo)))
            return rows
        if mc_row:
            skip = census_skip_record(num, mc_row, cargo)
            if skip is not None:
                return [_bulk_row(s, "MC", skip)]
            return [_bulk_row(s, "MC", check_mc(num, cargo))]
        if dot_row:
            mcs = census_row_mc_numbers(dot_row)
            skip = census_skip_record(mcs[0] if mcs else num,
                                      dot_row, cargo)
            if skip is not None:
                skip["usdot_number"] = num
                if not mcs:
                    skip["mc_number"] = ""
                return [_bulk_row(s, "USDOT", skip)]
            return [_bulk_row(s, "USDOT", check_usdot(num, cargo))]
        # Census knows neither identity. It can lag a brand new
        # carrier, so fall through and ask SAFER both ways.
    dot = check_usdot(digits, cargo)
    mc = check_mc(digits, cargo)

    def _usable(rec):
        return bool(rec.get("found")) and not rec.get("fetch_error") \
            and bool(rec.get("legal_name"))

    rows = []
    if _usable(dot):
        rows.append(_bulk_row(s, "USDOT", dot))
    if _usable(mc):
        rows.append(_bulk_row(s, "MC", mc))
    if rows:
        return rows
    if dot.get("found") and not dot.get("fetch_error"):
        return [_bulk_row(s, "USDOT", dot)]
    return [_bulk_row(s, "MC", mc)]


def _run_bulk_search(raw):
    """Bulk search: one MC/DOT per line, up to BULK_MAX_LINES, checked
    in parallel. Census identity maps are fetched first in two
    queries, so most lines cost one SAFER call or none. The run is
    deadline bounded (BULK_DEADLINE_SECONDS): lines still running
    when the deadline hits are returned as "Not checked" rows and
    the result is flagged partial. No line ends as a final Error."""
    lines = [ln.strip() for ln in (raw or "").splitlines() if ln.strip()]
    seen, uniq = set(), []
    for ln in lines:
        key = ln.lower()
        if key not in seen:
            seen.add(key)
            uniq.append(ln)
    capped = len(uniq) > BULK_MAX_LINES
    uniq = uniq[:BULK_MAX_LINES]
    mc_rows, dot_rows = _bulk_census_maps(uniq)
    rows = []
    unchecked = 0
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=SCAN_WORKERS)
    try:
        futs = [ex.submit(_bulk_line_check, ln, mc_rows, dot_rows)
                for ln in uniq]
        done, _not_done = concurrent.futures.wait(
            futs, timeout=BULK_DEADLINE_SECONDS)
        for fut, ln in zip(futs, uniq):
            if fut in done:
                try:
                    rows.extend(fut.result())
                except Exception:
                    app.logger.exception("Bulk line check failed")
                    rows.append({"input": ln, "kind": "Unknown",
                                 "mc_number": "", "usdot_number": "",
                                 "legal_name": "", "city": "",
                                 "state": "", "phone": "",
                                 "status": "Waiting for SAFER",
                                 "authority_status": "", "cargo": "",
                                 "qualified": False,
                                 "note": "The check could not finish. "
                                         "Try this number again in a bit."})
            else:
                unchecked += 1
                rows.append({"input": ln, "kind": "Unknown", "mc_number": "",
                             "usdot_number": "", "legal_name": "",
                             "city": "", "state": "", "phone": "",
                             "status": "Not checked",
                             "authority_status": "", "cargo": "",
                             "qualified": False,
                             "note": "Not checked. The bulk search ran out"
                                     " of time. Try this number on its own."})
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    return {"kind": "bulk", "rows": rows, "total": len(uniq),
            "checked": len(uniq) - unchecked,
            "qualified": sum(1 for r in rows if r["qualified"]),
            "not_found": sum(1 for r in rows if r["status"] == "Not Found"),
            "errors": sum(1 for r in rows
                          if r["status"] == "Waiting for SAFER"),
            "waiting": sum(1 for r in rows
                           if r["status"] == "Waiting for SAFER"),
            "capped": capped, "cap": BULK_MAX_LINES,
            "partial": unchecked > 0, "unchecked": unchecked}


@app.route("/search", methods=["GET", "POST"])
def carrier_search():
    """Public carrier search. No login needed. MC, USDOT, phone, email
    or company name; live SAFER data for numbers and names, the
    logged-in user's OWN saved carriers for phone/name reverse lookup
    (anonymous visitors never see saved carriers). Bulk mode checks a
    pasted list of MC/DOT numbers (up to 50) in one go."""
    user = current_user()
    # Single Search is the only single-search mode (its type dropdown
    # defaults to Auto-detect, so a separate Auto mode is redundant).
    # An old ?mode=auto link/bookmark is normalized to single, never an
    # error. The single form with Auto-detect behaves the same way.
    mode = (request.values.get("mode") or "single").strip().lower()
    if mode not in ("single", "bulk"):
        mode = "single"
    q = (request.values.get("q") or "").strip()
    # An explicit type (from the disambiguation "View record" links or the
    # Single Search form) always wins. Even when mode is absent and
    # defaults to "single". Only fall back to auto-detect when no type was
    # given at all. (Previously `mode == "auto"` forced stype back to
    # "auto", so the disambiguation links and Single Search with a chosen
    # type both re-ran auto-detect and showed the disambiguation again.)
    type_param = request.values.get("type")
    stype = (type_param or "auto").strip().lower()
    if stype not in ("auto", "mc", "usdot", "phone", "email", "name"):
        stype = "auto"
    bulk = (request.values.get("bulk") or "").strip()
    result = None
    # H3: rate-limit the public search so one IP cannot hammer SAFER /
    # Socrata or exhaust the server. Limits are generous for real use.
    if mode == "bulk" and bulk:
        bulk_limit = 30 if user else 10  # per hour
        if _rate_limited(("bulk", request.remote_addr), bulk_limit, 3600):
            result = {"kind": "message",
                      "text": "Too many bulk searches from this address. Please try again later."}
            return render_template("search.html", user=user, q=q, stype=stype,
                                   result=result, mode=mode, bulk=bulk), 429
        try:
            result = _run_bulk_search(bulk)
        except Exception:
            app.logger.exception("Bulk search failed")
            result = {"kind": "message",
                      "text": "Bulk search failed. Please try again."}
    elif q:
        if _rate_limited(("search", request.remote_addr), 30, 60):
            result = {"kind": "message",
                      "text": "Too many searches from this address. Please wait a minute and try again."}
            return render_template("search.html", user=user, q=q, stype=stype,
                                   result=result, mode=mode, bulk=bulk), 429
        try:
            result = _run_carrier_search(q, stype,
                                         user["id"] if user else None)
        except Exception:
            app.logger.exception("Carrier search failed for %r", q)
            result = {"kind": "message",
                      "text": "Search failed. Please try again."}
    return render_template("search.html", user=user, q=q, stype=stype,
                           result=result, mode=mode, bulk=bulk)


@app.route("/robots.txt")
def robots_txt():
    """Search engines may index the public carrier search. Login,
    dashboard and every account page stay out of the index. URLs
    come from the request, so a future custom domain works with no
    code change."""
    lines = [
        "User-agent: *",
        "Allow: /search",
        "Disallow: /login",
        "Disallow: /dashboard",
        "Disallow: /api/",
        "Disallow: /admin",
        "Disallow: /settings",
        "Disallow: /qualified",
        "Disallow: /motus",
        "Disallow: /register",
        "Disallow: /restarted",
        "Disallow: /saved",
        "Disallow: /notes",
        "Disallow: /history",
        "Disallow: /errors",
        "Disallow: /reports",
        "Disallow: /setup",
        "Disallow: /forgot",
        "Disallow: /reset",
        "Sitemap: %s" % url_for("sitemap_xml", _external=True),
        "",
    ]
    return Response("\n".join(lines), mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    """Only the public pages belong in the sitemap."""
    urls = [url_for("carrier_search", _external=True)]
    items = "".join(
        "<url><loc>%s</loc></url>" % html.escape(u) for u in urls)
    body = ('<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/'
            'sitemap/0.9">%s</urlset>' % items)
    return Response(body, mimetype="application/xml")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    error = ""
    if request.method == "POST":
        # H1: login attempts are rate-limited per IP (5/min, 20/hour).
        if _rate_limited(("login", request.remote_addr), 5, 60) or \
                _rate_limited(("login-h", request.remote_addr), 20, 3600):
            error = "Too many login attempts from this address. Try again later."
            return render_template("login.html", error=error), 429
        form = request.form.get("form", "login")
        conn = store.connect()
        try:
            if form == "signup":
                email = (request.form.get("email") or "").strip().lower()[:254]
                # Usernames are stored lowercased (like emails) so
                # 'Zack' and 'zack' cannot become two accounts.
                username = (request.form.get("username") or "").strip().lower()[:50]
                password = request.form.get("password") or ""
                if not email or not username or len(password) < MIN_PASSWORD_LEN:
                    error = "Email, username and a password of %d+ characters are required." % MIN_PASSWORD_LEN
                elif not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    # Server-side format check: an invalid address must
                    # never reach the code-send step (it would burn a
                    # code send on an address that cannot receive it).
                    error = "Enter a valid email address."
                elif _invite_required() and not _invite_valid(
                        request.form.get("invite_code")):
                    # H2 (2026-12-10): invite gate. Checked before any
                    # DB lookup or code send, on both the kill-switch
                    # paths below. Admin manual creation bypasses it.
                    error = ("A valid invite code is required to sign up. "
                             "Ask the site owner for one.")
                elif len(password) > 128:
                    error = "Password must be at most 128 characters."
                elif conn.execute("SELECT email FROM closed_demos WHERE email=?",
                                  (email,)).fetchone():
                    # A Demo account that was auto-closed can never sign
                    # up again with the same email. It must pay $5/month
                    # (owner's call) instead of getting a fresh trial.
                    # Admin manual creation bypasses this (separate route).
                    error = DEMO_BLOCKED_MESSAGE
                elif conn.execute("SELECT id FROM users WHERE email=? AND blocked=1",
                                  (email,)).fetchone():
                    # Owner block: a blocked email can never sign up
                    # again. No code is sent. Separate from the
                    # closed-Demo blocklist above; the messages differ.
                    error = BLOCKED_MESSAGE
                elif conn.execute("SELECT id FROM users WHERE email=? OR username=?",
                                  (email, username)).fetchone():
                    if not _email_auth_enabled():
                        # Kill-switch OFF: the pre-verification
                        # behaviour. A plain "already exists" error.
                        # (The generic reply below only applies while
                        # codes are being sent.)
                        error = ("An account with this email or username already exists. "
                                 "Try logging in instead.")
                    else:
                        # Enumeration fix: the reply is the SAME generic
                        # message as a fresh signup, and no code is sent
                        # and no pending row is created. An attacker
                        # cannot tell whether the email/username exists.
                        return render_template(
                            "login.html", error="",
                            message=("If an account does not already exist for "
                                     "this email, a 6-digit verification code "
                                     "was emailed to %s. Enter it below to "
                                     "finish creating your account. It expires "
                                     "in %d minutes."
                                     % (email, OTP_EXPIRY_MINUTES)),
                            signup_verify=True, signup_email=email)
                else:
                    if not _email_auth_enabled():
                        # Kill-switch OFF: no verification step. Create
                        # the account immediately, exactly as signup did
                        # before email verification existed (7-day Demo
                        # trial; the guards above already ran). No code
                        # is generated, no email is sent, no pending row.
                        # C1: signup NEVER creates an admin (see below).
                        try:
                            conn.execute(
                                "INSERT INTO users (email, username, password_hash, is_admin,"
                                " plan, created_at, access_expires_at) VALUES (?,?,?,?,?,?,?)",
                                (email, username, generate_password_hash(password),
                                 0, "Demo", now_str(), _future_str(DEMO_TRIAL_DAYS)))
                            conn.commit()
                        except sqlite3.IntegrityError:
                            conn.rollback()
                            error = ("An account with this email or username already exists. "
                                     "Try logging in instead.")
                            return render_template("login.html", error=error)
                        user = conn.execute(
                            "SELECT * FROM users WHERE email=?", (email,)).fetchone()
                        conn.execute(
                            "INSERT INTO login_events (user_id, identifier, success, ip,"
                            " created_at) VALUES (?,?,?,?,?)",
                            (user["id"], email, 1, request.remote_addr, now_str()))
                        conn.commit()
                        _log_admin_action(None, user["id"], "signup")
                        _login_user(user, bool(request.form.get("remember")))
                        return redirect(url_for("dashboard"))
                    # Signup email verification (Zack 2026-11-21): the
                    # account is created ONLY after the user proves
                    # they own the email with a 6-digit code. No user
                    # row exists until then. The pending signup
                    # (username + hashed password) lives server-side
                    # in pending_signups, and the final creation step
                    # reads it from there, never from client data.
                    # C1: signup NEVER creates an admin. The admin
                    # account comes only from ROAD_ADMIN_EMAIL /
                    # ROAD_ADMIN_PASSWORD. A new signup is a 7-day
                    # demo trial (plan 'Demo'); only the admin can
                    # give Lifetime access.
                    if _rate_limited(("signup-verify-request", email),
                                     OTP_MAX_REQUESTS, OTP_REQUEST_WINDOW) or \
                            _rate_limited(("signup-verify-request-ip",
                                           request.remote_addr), 20, 3600):
                        error = ("Too many code requests. Try again later.")
                        return render_template("login.html", error=error), 429
                    code = "%06d" % secrets.randbelow(1000000)
                    expires = (datetime.now()
                               + timedelta(minutes=OTP_EXPIRY_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                    conn.execute("UPDATE pending_signups SET used=1"
                                 " WHERE email=? AND used=0", (email,))
                    conn.execute(
                        "INSERT INTO pending_signups (email, username,"
                        " password_hash, remember, code_hash, used,"
                        " created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)",
                        (email, username, generate_password_hash(password),
                         1 if request.form.get("remember") else 0,
                         generate_password_hash(code), 0, now_str(), expires))
                    conn.commit()
                    _otp_fails_clear(email)  # a fresh code restarts the guess budget
                    ok, send_error = _send_signup_verify_email(email, code)
                    if not ok:
                        # The pending row is already stored; without a
                        # sent email its code can never be used (it
                        # expires in 10 minutes). But drop it anyway
                        # so a later misconfiguration cannot leak a
                        # live code.
                        conn.execute("UPDATE pending_signups SET used=1"
                                     " WHERE email=? AND used=0", (email,))
                        conn.commit()
                        error = send_error
                    else:
                        return render_template(
                            "login.html", error="",
                            message=("If an account does not already exist for "
                                     "this email, a 6-digit verification code "
                                     "was emailed to %s. Enter it below to "
                                     "finish creating your account. It expires "
                                     "in %d minutes."
                                     % (email, OTP_EXPIRY_MINUTES)),
                            signup_verify=True, signup_email=email)
            else:
                ident = (request.form.get("identifier") or "").strip()
                password = request.form.get("password") or ""
                # A half-finished 2FA step from an earlier attempt must
                # not linger into this login.
                session.pop("totp_user_id", None)
                session.pop("totp_remember", None)
                user = conn.execute(
                    "SELECT * FROM users WHERE email=? OR username=?",
                    (ident.lower(), ident.lower())).fetchone()
                # Timing oracle: always run a hash check, even for an
                # unknown identifier, so the response time does not
                # reveal whether the account exists.
                if user:
                    ok = check_password_hash(user["password_hash"], password)
                else:
                    check_password_hash(_DUMMY_PASSWORD_HASH, password)
                    ok = False
                if ok and _is_blocked(user):
                    # Owner block: refused at login, even with the right
                    # password. Checked only after the password checks
                    # out. Like the expired-Demo close below. So a
                    # wrong password never reveals the block. No
                    # session is created and nothing is deleted.
                    conn.execute(
                        "INSERT INTO login_events (user_id, identifier,"
                        " success, ip, created_at) VALUES (?,?,?,?,?)",
                        (user["id"], ident, 0, request.remote_addr, now_str()))
                    conn.commit()
                    error = BLOCKED_MESSAGE
                    return render_template("login.html", error=error)
                if ok:
                    # Auto-close: a Demo trial that has ended closes the
                    # account on login. But only after the password
                    # checks out, so a wrong-password attempt deletes
                    # nothing. 2FA never applies here (only the admin
                    # can enable 2FA, and the admin never expires).
                    expired, _ = _demo_status(dict(user))
                    if expired:
                        _close_expired_demo(dict(user))
                        error = _expiry_closed_message(dict(user))
                        return render_template("login.html", error=error)
                if ok and _totp_enabled(user):
                    # Password is right, but 2FA is on for this account:
                    # hold the login at the second step. No login event
                    # or last-login update yet. Those happen in
                    # login_totp once the code checks out.
                    if pyotp is None:
                        error = ("Two-factor verification is unavailable"
                                 " right now. Try again later.")
                    else:
                        session["totp_user_id"] = user["id"]
                        session["totp_remember"] = bool(request.form.get("remember"))
                        return render_template("login.html", error="",
                                               totp_required=True,
                                               totp_username=user["username"])
                    return render_template("login.html", error=error)
                conn.execute(
                    "INSERT INTO login_events (user_id, identifier, success, ip,"
                    " created_at) VALUES (?,?,?,?,?)",
                    (user["id"] if user else None, ident, 1 if ok else 0,
                     request.remote_addr, now_str()))
                if ok:
                    conn.execute(
                        "UPDATE users SET last_login=?, login_count=login_count+1"
                        " WHERE id=?", (now_str(), user["id"]))
                    conn.commit()
                    _login_user(user, request.form.get("remember"))
                    return redirect(url_for("dashboard"))
                conn.commit()
                error = "Invalid username/email or password."
        finally:
            conn.close()
    return render_template("login.html", error=error)


@app.route("/login/totp", methods=["POST"])
def login_totp():
    """Second login step for accounts with 2FA enabled.

    Reached only after the password step succeeded (session holds
    totp_user_id). Wrong codes share the login rate-limit budget
    (5/min, 20/hour per IP) and are logged as failed logins, exactly
    like wrong passwords."""
    if _rate_limited(("login", request.remote_addr), 5, 60) or \
            _rate_limited(("login-h", request.remote_addr), 20, 3600):
        error = "Too many login attempts from this address. Try again later."
        return render_template("login.html", error=error,
                               totp_required=True), 429
    uid = session.get("totp_user_id")
    if not uid:
        return redirect(url_for("login"))
    conn = store.connect()
    try:
        user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not user or not _totp_enabled(user):
            session.pop("totp_user_id", None)
            session.pop("totp_remember", None)
            return redirect(url_for("login"))
        code = request.form.get("totp_code") or ""
        # _totp_verify_stored resolves encrypted or legacy-plaintext
        # secrets, and transparently re-encrypts a legacy secret in
        # place on success (same transaction, committed below).
        if pyotp is None or not _totp_verify_stored(
                user["totp_secret"], code, conn, user["id"]):
            conn.execute(
                "INSERT INTO login_events (user_id, identifier, success, ip,"
                " created_at) VALUES (?,?,?,?,?)",
                (user["id"], user["username"], 0,
                 request.remote_addr, now_str()))
            conn.commit()
            return render_template("login.html",
                                   error="Invalid verification code. Try again.",
                                   totp_required=True,
                                   totp_username=user["username"])
        conn.execute(
            "INSERT INTO login_events (user_id, identifier, success, ip,"
            " created_at) VALUES (?,?,?,?,?)",
            (user["id"], user["username"], 1,
             request.remote_addr, now_str()))
        conn.execute(
            "UPDATE users SET last_login=?, login_count=login_count+1"
            " WHERE id=?", (now_str(), user["id"]))
        conn.commit()
        remember = session.pop("totp_remember", None)
        session.pop("totp_user_id", None)
        _login_user(user, remember)
        return redirect(url_for("dashboard"))
    finally:
        conn.close()


@app.route("/login/otp", methods=["GET"])
def login_otp():
    """Email-code sign-in, step 1: ask for the email/username."""
    if current_user():
        return redirect(url_for("dashboard"))
    if not _email_auth_enabled():
        return render_template("login.html", error=EMAIL_AUTH_OFF_MESSAGE)
    return render_template("login.html", error="", otp_request=True)


@app.route("/login/otp/request", methods=["POST"])
def login_otp_request():
    """Email-code sign-in, step 1 submit: email the 6-digit code.

    The reply never reveals whether the identifier has an account
    (same as /forgot). But a code is only sent when it does. An
    expired Demo account is NOT closed here: the code is the
    credential, and closing happens only after it checks out, in
    login_otp_verify (like the password login)."""
    if current_user():
        return redirect(url_for("dashboard"))
    if not _email_auth_enabled():
        # Kill-switch OFF: no code is sent and no code row is written.
        return render_template("login.html", error=EMAIL_AUTH_OFF_MESSAGE)
    # A half-finished 2FA step from an earlier attempt must not linger.
    session.pop("totp_user_id", None)
    session.pop("totp_remember", None)
    ident = (request.form.get("identifier") or "").strip()
    email_key = ident.lower()
    # M5 (2026-12-10): 5 OTP requests per email per 15 minutes,
    # plus 20/hour per IP so one address cannot spray many emails.
    if _rate_limited(("otp-request", email_key), OTP_MAX_REQUESTS,
                     OTP_REQUEST_WINDOW) or \
            _rate_limited(("otp-request-ip", request.remote_addr), 20, 3600):
        return render_template("login.html", error="Too many code requests. "
                               "Try again later.",
                               otp_request=True), 429
    message = ("If an account exists for that email/username, a 6-digit "
               "login code was sent to the registered email. It expires "
               "in %d minutes." % OTP_EXPIRY_MINUTES)
    conn = store.connect()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE email=? OR username=?",
            (email_key, ident.lower())).fetchone()
        if user and _is_blocked(user):
            # Owner block: never send a login code to a blocked user.
            # The reply stays generic (same as an unknown identifier)
            # so the block is not revealed to anyone typing the email.
            return render_template("login.html", error="", message=message,
                                   otp_verify=True, otp_identifier=ident)
        if not user:
            return render_template("login.html", error="", message=message,
                                   otp_verify=True, otp_identifier=ident)
        code = "%06d" % secrets.randbelow(1000000)
        expires = (datetime.now()
                   + timedelta(minutes=OTP_EXPIRY_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE login_otps SET used=1 WHERE user_id=? AND used=0",
                     (user["id"],))
        conn.execute(
            "INSERT INTO login_otps (user_id, code_hash, used, created_at,"
            " expires_at) VALUES (?,?,?,?,?)",
            (user["id"], generate_password_hash(code), 0, now_str(), expires))
        conn.commit()
        _otp_fails_clear(email_key)  # a fresh code restarts the guess budget
    finally:
        conn.close()
    ok, send_error = _send_login_otp_email(user["email"], code)
    if not ok:
        # The code row is already stored; without a sent email it can
        # never be used (it expires in 10 minutes). But drop it
        # anyway so a later misconfiguration cannot leak a live code.
        conn = store.connect()
        try:
            conn.execute("UPDATE login_otps SET used=1 WHERE user_id=? AND used=0",
                         (user["id"],))
            conn.commit()
        finally:
            conn.close()
        return render_template("login.html", error=send_error,
                               otp_request=True)
    _log_admin_action(None, user["id"], "otp_code_sent")
    return render_template("login.html", error="", message=message,
                           otp_verify=True, otp_identifier=ident)


@app.route("/login/otp/verify", methods=["POST"])
def login_otp_verify():
    """Email-code sign-in, step 2: check the 6-digit code and log in.

    Wrong codes share the login rate-limit budget (like login_totp)
    and the per-email guess budget (5 per 15 min); after 5 wrong
    guesses the live code is cancelled. A correct code is single-use.
    After the code checks out, an expired Demo account is closed
    (never logged in) and a TOTP-enabled account still goes through
    the unchanged TOTP step."""
    if current_user():
        return redirect(url_for("dashboard"))
    if not _email_auth_enabled():
        # Kill-switch OFF: no code is ever accepted while off.
        return render_template("login.html", error=EMAIL_AUTH_OFF_MESSAGE)
    if _rate_limited(("login", request.remote_addr), 5, 60) or \
            _rate_limited(("login-h", request.remote_addr), 20, 3600):
        error = "Too many login attempts from this address. Try again later."
        return render_template("login.html", error=error,
                               otp_verify=True,
                               otp_identifier=request.form.get("identifier") or ""), 429
    ident = (request.form.get("identifier") or "").strip()
    code = (request.form.get("code") or "").strip()
    email_key = ident.lower()
    if _rate_limited(("otp-verify", email_key), OTP_MAX_ATTEMPTS,
                     OTP_VERIFY_WINDOW):
        error = "Too many code attempts for this email. Try again later."
        return render_template("login.html", error=error,
                               otp_verify=True, otp_identifier=ident), 429
    conn = store.connect()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE email=? OR username=?",
            (email_key, ident.lower())).fetchone()
        row = None
        if user:
            row = conn.execute(
                "SELECT * FROM login_otps WHERE user_id=? AND used=0"
                " ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
        if not user or not row:
            fails = _otp_fails_inc(email_key)
            cancelled = False
            if user and fails >= OTP_MAX_ATTEMPTS:
                conn.execute("UPDATE login_otps SET used=1"
                             " WHERE user_id=? AND used=0", (user["id"],))
                _otp_fails_clear(email_key)
                cancelled = True
            if user:
                conn.execute(
                    "INSERT INTO login_events (user_id, identifier, success,"
                    " ip, created_at) VALUES (?,?,?,?,?)",
                    (user["id"], ident, 0, request.remote_addr, now_str()))
            conn.commit()
            error = ("Too many wrong codes. This code was cancelled. "
                     "Request a new one.") if cancelled else \
                    "Invalid or expired code. Request a new one."
            return render_template("login.html", error=error,
                                   otp_verify=True, otp_identifier=ident)
        if row["expires_at"] < now_str():
            _otp_fails_clear(email_key)
            return render_template("login.html",
                                   error="That code has expired. Request a new one.",
                                   otp_verify=True, otp_identifier=ident)
        if not check_password_hash(row["code_hash"], code):
            fails = _otp_fails_inc(email_key)
            conn.execute(
                "INSERT INTO login_events (user_id, identifier, success,"
                " ip, created_at) VALUES (?,?,?,?,?)",
                (user["id"], ident, 0, request.remote_addr, now_str()))
            if fails >= OTP_MAX_ATTEMPTS:
                conn.execute("UPDATE login_otps SET used=1"
                             " WHERE user_id=? AND used=0", (user["id"],))
                conn.commit()
                _otp_fails_clear(email_key)
                error = ("Too many wrong codes. This code was cancelled. "
                         "Request a new one.")
            else:
                conn.commit()
                error = "Invalid code. Try again."
            return render_template("login.html", error=error,
                                   otp_verify=True, otp_identifier=ident)
        # Code is right: single-use, then the normal login steps.
        conn.execute("UPDATE login_otps SET used=1 WHERE id=?", (row["id"],))
        conn.commit()
        _otp_fails_clear(email_key)
        user = dict(user)
    finally:
        conn.close()
    if _is_blocked(user):
        # Owner block: a code issued before the block can never be
        # used after it. And the code is already spent (single-use).
        # Checked only after the code checks out, so a wrong code
        # never reveals the block.
        conn = store.connect()
        try:
            conn.execute(
                "INSERT INTO login_events (user_id, identifier, success,"
                " ip, created_at) VALUES (?,?,?,?,?)",
                (user["id"], ident, 0, request.remote_addr, now_str()))
            conn.commit()
        finally:
            conn.close()
        return render_template("login.html", error=BLOCKED_MESSAGE)
    expired, _ = _demo_status(user)
    if expired:
        _close_expired_demo(user)
        return render_template("login.html",
                               error=_expiry_closed_message(user))
    if _totp_enabled(user):
        if pyotp is None:
            return render_template("login.html",
                                   error="Two-factor verification is unavailable"
                                         " right now. Try again later.",
                                   otp_verify=True, otp_identifier=ident)
        session["totp_user_id"] = user["id"]
        session["totp_remember"] = False
        return render_template("login.html", error="",
                               totp_required=True,
                               totp_username=user["username"])
    conn = store.connect()
    try:
        conn.execute(
            "INSERT INTO login_events (user_id, identifier, success, ip,"
            " created_at) VALUES (?,?,?,?,?)",
            (user["id"], ident, 1, request.remote_addr, now_str()))
        conn.execute(
            "UPDATE users SET last_login=?, login_count=login_count+1"
            " WHERE id=?", (now_str(), user["id"]))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(None, user["id"], "otp_login")
    _login_user(user, False)
    return redirect(url_for("dashboard"))


@app.route("/signup/verify", methods=["POST"])
def signup_verify():
    """Signup email verification, step 2: check the 6-digit code and
    create the account.

    The pending signup (username + hashed password) is read from the
    server-side pending_signups row. Never from client data. Wrong
    codes share the login rate-limit budget (like login_otp_verify)
    and the per-email guess budget (5 per 15 min); after 5 wrong
    guesses the live code is cancelled. A correct code is single-use.
    The account is created as a 7-day Demo trial, exactly as signup
    did before verification existed."""
    if current_user():
        return redirect(url_for("dashboard"))
    if not _email_auth_enabled():
        # Kill-switch OFF: no pending signup is ever verified while
        # off. Sign up again and the account is created at once.
        return render_template("login.html", error=SIGNUP_VERIFY_OFF_MESSAGE)
    if _rate_limited(("login", request.remote_addr), 5, 60) or \
            _rate_limited(("login-h", request.remote_addr), 20, 3600):
        error = "Too many login attempts from this address. Try again later."
        return render_template("login.html", error=error,
                               signup_verify=True,
                               signup_email=request.form.get("email") or ""), 429
    # A half-finished 2FA step from an earlier attempt must not linger.
    session.pop("totp_user_id", None)
    session.pop("totp_remember", None)
    email = (request.form.get("email") or "").strip().lower()[:254]
    code = (request.form.get("code") or "").strip()
    if _rate_limited(("otp-verify", email), OTP_MAX_ATTEMPTS,
                     OTP_VERIFY_WINDOW):
        error = "Too many code attempts for this email. Try again later."
        return render_template("login.html", error=error,
                               signup_verify=True, signup_email=email), 429
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT * FROM pending_signups WHERE email=? AND used=0"
            " ORDER BY id DESC LIMIT 1", (email,)).fetchone()
        if not row:
            fails = _otp_fails_inc(email)
            cancelled = False
            if fails >= OTP_MAX_ATTEMPTS:
                conn.execute("UPDATE pending_signups SET used=1"
                             " WHERE email=? AND used=0", (email,))
                _otp_fails_clear(email)
                cancelled = True
            conn.execute(
                "INSERT INTO login_events (user_id, identifier, success,"
                " ip, created_at) VALUES (?,?,?,?,?)",
                (None, email, 0, request.remote_addr, now_str()))
            conn.commit()
            error = ("Too many wrong codes. This code was cancelled. "
                     "Request a new one.") if cancelled else \
                    "Invalid or expired code. Request a new one."
            return render_template("login.html", error=error,
                                   signup_verify=True, signup_email=email)
        if row["expires_at"] < now_str():
            _otp_fails_clear(email)
            conn.execute(
                "INSERT INTO login_events (user_id, identifier, success,"
                " ip, created_at) VALUES (?,?,?,?,?)",
                (None, email, 0, request.remote_addr, now_str()))
            conn.commit()
            return render_template("login.html",
                                   error="That code has expired. Request a new one.",
                                   signup_verify=True, signup_email=email)
        if not check_password_hash(row["code_hash"], code):
            fails = _otp_fails_inc(email)
            conn.execute(
                "INSERT INTO login_events (user_id, identifier, success,"
                " ip, created_at) VALUES (?,?,?,?,?)",
                (None, email, 0, request.remote_addr, now_str()))
            if fails >= OTP_MAX_ATTEMPTS:
                conn.execute("UPDATE pending_signups SET used=1"
                             " WHERE email=? AND used=0", (email,))
                conn.commit()
                _otp_fails_clear(email)
                error = ("Too many wrong codes. This code was cancelled. "
                         "Request a new one.")
            else:
                conn.commit()
                error = "Invalid code. Try again."
            return render_template("login.html", error=error,
                                   signup_verify=True, signup_email=email)
        # Code is right: single-use, then create the account from the
        # server-side pending row.
        conn.execute("UPDATE pending_signups SET used=1 WHERE id=?", (row["id"],))
        conn.commit()
        _otp_fails_clear(email)
        pending = dict(row)
    finally:
        conn.close()
    # Re-check the guards at creation time (a parallel signup or an
    # admin action could have changed things since the code was sent).
    conn = store.connect()
    try:
        if conn.execute("SELECT email FROM closed_demos WHERE email=?",
                        (pending["email"],)).fetchone():
            return render_template("login.html", error=DEMO_BLOCKED_MESSAGE)
        if conn.execute("SELECT id FROM users WHERE email=? AND blocked=1",
                        (pending["email"],)).fetchone():
            # Owner block: the email's account was blocked after the
            # code was sent. No second account is created.
            return render_template("login.html", error=BLOCKED_MESSAGE)
        if conn.execute("SELECT id FROM users WHERE email=? OR username=?",
                        (pending["email"], pending["username"])).fetchone():
            return render_template(
                "login.html",
                error="An account with this email or username already exists. Try logging in instead.")
        # Audit fix 4 (same race as the old signup INSERT): the
        # existence check above and this INSERT can race on a
        # double-click. Catch the UNIQUE violation instead of 500'ing.
        try:
            conn.execute(
                "INSERT INTO users (email, username, password_hash, is_admin,"
                " plan, created_at, access_expires_at) VALUES (?,?,?,?,?,?,?)",
                (pending["email"], pending["username"],
                 pending["password_hash"], 0, "Demo", now_str(),
                 _future_str(DEMO_TRIAL_DAYS)))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            return render_template(
                "login.html",
                error="An account with this email or username already exists. Try logging in instead.")
        user = conn.execute(
            "SELECT * FROM users WHERE email=?", (pending["email"],)).fetchone()
        conn.execute(
            "INSERT INTO login_events (user_id, identifier, success, ip,"
            " created_at) VALUES (?,?,?,?,?)",
            (user["id"], pending["email"], 1, request.remote_addr, now_str()))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(None, user["id"], "signup_verified")
    _login_user(user, bool(pending["remember"]))
    return redirect(url_for("dashboard"))


@app.route("/signup/verify/resend", methods=["POST"])
def signup_verify_resend():
    """Send a fresh verification code for a pending signup (same
    username/password, new code). Counts against the same per-email
    request budget as the first code (5 per 15 min)."""
    if current_user():
        return redirect(url_for("dashboard"))
    if not _email_auth_enabled():
        # Kill-switch OFF: no fresh code is ever sent while off.
        return render_template("login.html", error=SIGNUP_VERIFY_OFF_MESSAGE)
    session.pop("totp_user_id", None)
    session.pop("totp_remember", None)
    email = (request.form.get("email") or "").strip().lower()[:254]
    if _rate_limited(("signup-verify-request", email),
                     OTP_MAX_REQUESTS, OTP_REQUEST_WINDOW) or \
            _rate_limited(("signup-verify-request-ip",
                           request.remote_addr), 20, 3600):
        return render_template(
            "login.html",
            error="Too many code requests. Try again later.",
            signup_verify=True, signup_email=email), 429
    conn = store.connect()
    try:
        if conn.execute("SELECT id FROM users WHERE email=? AND blocked=1",
                        (email,)).fetchone():
            # Owner block: no fresh code for a blocked email.
            return render_template("login.html", error=BLOCKED_MESSAGE,
                                   signup_verify=True, signup_email=email)
        row = conn.execute(
            "SELECT * FROM pending_signups WHERE email=? AND used=0"
            " ORDER BY id DESC LIMIT 1", (email,)).fetchone()
        if not row:
            # Enumeration fix: same generic message as a successful
            # resend. No code is sent, and the caller cannot tell
            # whether a pending signup exists for this email.
            return render_template(
                "login.html", error="",
                message=("A new 6-digit verification code was emailed to %s. "
                         "It expires in %d minutes."
                         % (email, OTP_EXPIRY_MINUTES)),
                signup_verify=True, signup_email=email)
        code = "%06d" % secrets.randbelow(1000000)
        expires = (datetime.now()
                   + timedelta(minutes=OTP_EXPIRY_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE pending_signups SET used=1"
                     " WHERE email=? AND used=0", (email,))
        conn.execute(
            "INSERT INTO pending_signups (email, username, password_hash,"
            " remember, code_hash, used, created_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (row["email"], row["username"], row["password_hash"],
             row["remember"], generate_password_hash(code), 0,
             now_str(), expires))
        conn.commit()
        _otp_fails_clear(email)
    finally:
        conn.close()
    ok, send_error = _send_signup_verify_email(email, code)
    if not ok:
        conn = store.connect()
        try:
            conn.execute("UPDATE pending_signups SET used=1"
                         " WHERE email=? AND used=0", (email,))
            conn.commit()
        finally:
            conn.close()
        return render_template("login.html", error=send_error,
                               signup_verify=True, signup_email=email)
    return render_template(
        "login.html", error="",
        message=("A new 6-digit verification code was emailed to %s. "
                 "It expires in %d minutes." % (email, OTP_EXPIRY_MINUTES)),
        signup_verify=True, signup_email=email)


@app.route("/logout", methods=["POST"])
def logout():
    # Flask sessions are client-side (signed cookies), so clearing the
    # session alone would leave the old cookie value valid. Bump the
    # session version first so the old cookie dies for real. This signs
    # the user out on every device.
    user = current_user()
    if user:
        _bump_session_version(user["id"])
    # Audit fix 1: keep the CSRF token across logout too. A login form
    # rendered before the logout keeps working. This is safe: the token
    # is not an auth credential, and the session-version bump above has
    # already killed the old login on every device.
    csrf = session.get("_csrf")
    session.clear()
    if csrf:
        session["_csrf"] = csrf
    return redirect(url_for("login"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    """Request a password reset (H1, 2026-12-10: codes are stored
    HASHED only. The admin can no longer read a live code off the Admin
    page). The request is listed on the Admin page (user, time, expiry);
    the admin presses "Generate code" there, a fresh code is created and
    shown to the admin ONCE in a flash message, and the admin relays it
    to the user. The user then enters it on the Reset Password page."""
    message = ""
    error = ""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()[:254]
        # Audit fix 8: like /reset, limit code requests (5 per 15 min per
        # email) so the admin's Password Reset Requests list cannot be
        # flooded. Applied before the lookup. Never reveal whether the
        # email has an account.
        if _rate_limited(("forgot", email), 5, 900) or \
                _rate_limited(("forgot-ip", request.remote_addr), 20, 3600):
            error = "Too many reset requests. Try again later."
            return render_template("forgot.html", message=message, error=error), 429
        conn = store.connect()
        try:
            user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if user:
                # Only the newest code works: invalidate any prior
                # unused reset codes for this user first (same pattern
                # as the OTP / signup-code flows).
                conn.execute("UPDATE password_resets SET used=1"
                             " WHERE user_id=? AND used=0", (user["id"],))
                # H1: the code is hashed at once (same pattern as
                # login OTP / signup codes) and the plaintext is never
                # stored, logged, or displayed. Nobody can read this
                # code back. The admin generates a fresh, shown-once
                # code for the request instead (see /admin/reset-code).
                code = "%06d" % secrets.randbelow(1000000)
                expires = (datetime.now() + timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "INSERT INTO password_resets (user_id, code_hash,"
                    " created_at, expires_at)"
                    " VALUES (?,?,?,?)",
                    (user["id"], generate_password_hash(code), now_str(),
                     expires))
                conn.commit()
                if _code_email_configured():
                    # Brevo, Resend or SMTP is set up, so the code
                    # goes straight to the user by email. The admin
                    # relay on the Admin page still works as a
                    # fallback. The result is not shown either way,
                    # so nothing reveals whether the account exists.
                    _send_reset_code_email(email, code)
            # L2: the same message either way. Never reveal whether the
            # email has an account.
            if _code_email_configured():
                message = ("If an account exists for that email, a reset code "
                           "was emailed to it. Enter the code on the Reset "
                           "Password page. The code expires in 15 minutes.")
            else:
                message = ("If an account exists for that email, a reset was requested. "
                           "Ask the site admin to generate your one-time code, "
                           "then use it on the Reset Password page. "
                           "The code expires in 15 minutes.")
        finally:
            conn.close()
    return render_template("forgot.html", message=message, error=error)


@app.route("/reset", methods=["GET", "POST"])
def reset_password():
    error = ""
    done = False
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()[:254]
        code = (request.form.get("code") or "").strip()
        password = request.form.get("password") or ""
        # H2/M5: reset-code guesses are rate-limited per email
        # (5 per 15 min) and per IP (20/hour).
        if _rate_limited(("reset", email), 5, 900) or \
                _rate_limited(("reset-ip", request.remote_addr), 20, 3600):
            error = "Too many attempts. Try again later."
            return render_template("reset.html", error=error, done=done), 429
        conn = store.connect()
        try:
            user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            row = None
            if user:
                # H1: fetch the newest live reset row and compare the
                # submitted code against its HASH. The plaintext code
                # is never stored, so it can never be read back or
                # matched in SQL.
                row = conn.execute(
                    "SELECT * FROM password_resets WHERE user_id=? AND used=0"
                    " ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
            if not user or not row or not check_password_hash(
                    row["code_hash"], code):
                # H2: after 5 failed guesses the live code is invalidated,
                # so the 6-digit code cannot be brute-forced. The count
                # lives in SQLite (audit fix 9). Shared across workers.
                fails = _reset_fails_inc(email)
                if user and fails >= 5:
                    conn.execute("UPDATE password_resets SET used=1"
                                 " WHERE user_id=? AND used=0", (user["id"],))
                    conn.commit()
                    _reset_fails_clear(email)
                error = "Invalid email or code."
            elif row["expires_at"] < now_str():
                _reset_fails_clear(email)
                error = "That code has expired. Request a new one."
            elif len(password) < MIN_PASSWORD_LEN or len(password) > 128:
                error = "Password must be %d to 128 characters." % MIN_PASSWORD_LEN
            else:
                conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                             (generate_password_hash(password), user["id"]))
                conn.execute("UPDATE password_resets SET used=1 WHERE id=?", (row["id"],))
                conn.commit()
                _reset_fails_clear(email)
                _bump_session_version(user["id"])  # M2: kill other sessions
                _log_admin_action(None, user["id"], "password_reset")
                done = True
        finally:
            conn.close()
    return render_template("reset.html", error=error, done=done)


# ---------------------------------------------------------------- dashboard

def _pickup_line_entries(conn):
    """Built-in pickup lines plus owner-added custom lines, in the same
    order the Pickup Lines page and /api/reference show them."""
    lines = [{"categories": list(tags), "category": tags[0], "line": t}
             for tags, t in PICKUP_LINES]
    for row in conn.execute(
            "SELECT * FROM custom_pickup_lines ORDER BY id").fetchall():
        tags = [c.strip() for c in (row["categories"] or "").split(",")
                if c.strip()]
        lines.append({"categories": tags,
                      "category": tags[0] if tags else "",
                      "line": row["line"]})
    return lines


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    settings = get_settings(user["id"])
    # A leftover scan from an earlier session must show as Paused, never
    # resume on its own.
    mark_stale_scans_paused(user["id"])
    conn = store.connect()
    try:
        scan = conn.execute(
            "SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (user["id"],)).fetchone()
        # Entity shows the carrier's legal name when one was recorded
        # for that MC (carriers table), falling back to the raw
        # entity type ("CARRIER") stored in scan_log.
        log = conn.execute(
            "SELECT mc_number, status,"
            " COALESCE((SELECT legal_name FROM carriers"
            " WHERE carriers.user_id=scan_log.user_id"
            " AND carriers.mc_number=scan_log.mc_number"
            " AND legal_name IS NOT NULL AND legal_name<>''"
            " ORDER BY id DESC LIMIT 1), entity) AS entity,"
            " power_units, cargo, checked_at, note"
            " FROM scan_log WHERE user_id=? ORDER BY id DESC LIMIT 25",
            (user["id"],)).fetchall()
        totals = conn.execute(
            "SELECT COUNT(*) c, SUM(qualified) q FROM scans WHERE user_id=?",
            (user["id"],)).fetchone()
        # CSV export has no row cap. Show how many carriers the
        # Download CSV button will export, so the count is visible
        # where the download is offered.
        scan_csv_count = conn.execute(
            "SELECT COUNT(*) FROM carriers WHERE user_id=? AND source='scan'",
            (user["id"],)).fetchone()[0]
        demo_expired, demo_days_left = _demo_status(user)
        # Smart Pickup Line card: one line from the real pickup-lines
        # list (built-ins + owner-added customs). Deterministic by day
        # so the card changes daily; ?pickup=N steps to another line.
        entries = _pickup_line_entries(conn)
        pickup_idx = request.args.get("pickup", type=int)
        if pickup_idx is None:
            pickup_idx = datetime.now().toordinal() % len(entries)
        pickup_idx %= len(entries)
        entry = entries[pickup_idx]
        return render_template(
            "dashboard.html", user=user, settings=settings,
            scan=dict(scan) if scan else None,
            log=[dict(r) for r in log],
            total_scanned=totals["c"] or 0,
            scan_csv_count=scan_csv_count,
            commodities=commodity_names(),
            running=user["id"] in RUNNING_SCANS,
            demo_expired=demo_expired,
            demo_days_left=demo_days_left,
            pickup_line=entry["line"],
            pickup_category=entry["category"],
            pickup_next=(pickup_idx + 1) % len(entries),
            pickup_idx=pickup_idx + 1, pickup_total=len(entries),
            access_end_date=_format_access_end(_access_expiry(user)))
    finally:
        conn.close()


@app.route("/api/status")
@login_required
def api_status():
    user = current_user()
    mark_stale_scans_paused(user["id"])
    if _user_rate_limited(user["id"], "api-status", 180, 60):
        return jsonify({"ok": False, "error": "Too many requests. Try again later."}), 429
    conn = store.connect()
    try:
        scan = conn.execute(
            "SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (user["id"],)).fetchone()
        if not scan:
            return jsonify({"running": False, "current": 0, "total": 0,
                            "results_count": 0, "error_count": 0,
                            "not_found_count": 0, "elapsed_seconds": 0,
                            "eta_seconds": 0, "rate_per_min": 0,
                            "retrying": 0, "provisional": 0,
                            "census_skipped": 0, "safer_calls": 0,
                            "next_retry_in": 0, "summary": "",
                            "recent_log": [], "status": "Idle",
                            "can_resume": False})
        scan = dict(scan)
        log = conn.execute(
            "SELECT mc_number, status,"
            " COALESCE((SELECT legal_name FROM carriers"
            " WHERE carriers.user_id=scan_log.user_id"
            " AND carriers.mc_number=scan_log.mc_number"
            " AND legal_name IS NOT NULL AND legal_name<>''"
            " ORDER BY id DESC LIMIT 1), entity) AS entity,"
            " power_units, cargo, checked_at, note"
            " FROM scan_log WHERE user_id=? AND scan_id=? "
            "ORDER BY id DESC LIMIT 25",
            (user["id"], scan["scan_id"])).fetchall()
        elapsed = scan["duration_seconds"] or 0
        if scan["status"] == "running" and scan["started_at"]:
            # Audit fix 10: a malformed stored timestamp (only reachable
            # by direct DB edits) used to 500 every status poll.
            try:
                elapsed = int((datetime.now() - datetime.strptime(
                    scan["started_at"], "%Y-%m-%d %H:%M:%S")).total_seconds())
            except (TypeError, ValueError):
                elapsed = 0
        rate = (scan["checked"] / elapsed * 60) if elapsed > 0 else 0
        remaining = scan["total"] - scan["checked"]
        eta = int(remaining / rate * 60) if rate > 0 else 0
        # Live counters from the running scan when there is one.
        # After it ends the same numbers come from the scan row.
        live = (RUNNING_SCANS.get(user["id"]) or {}).get("stats") or {}
        retrying = live.get("retrying", scan.get("retrying") or 0)
        provisional = live.get("provisional",
                               scan.get("provisional") or 0)
        census_skipped = live.get("census_skipped",
                                  scan.get("census_skipped") or 0)
        safer_calls = live.get("safer_calls",
                               scan.get("safer_calls") or 0)
        next_retry_in = 0
        if live.get("next_retry_at"):
            next_retry_in = max(
                0, int(live["next_retry_at"] - time.time()))
        skipped = max(0, scan["checked"] - scan["qualified"]
                      - scan["not_found"])
        waiting_message = live.get("waiting_message") or ""
        if scan["status"] == "running" and retrying \
                and not waiting_message:
            waiting_message = (
                "SAFER is not answering right now, so this scan is "
                "waiting and trying again on its own. Nothing is "
                "lost. You can leave it running, or press Stop and "
                "resume later.")
        summary = ""
        if scan["status"] in ("Completed", "Stopped"):
            mins, secs = divmod(int(elapsed or 0), 60)
            summary = (
                "Scan %s. %d MCs checked in %d min %d sec. "
                "%d qualified, %d skipped, %d not found. "
                "Census skipped %d without a SAFER call. "
                "SAFER was called %d times."
                % (scan["status"].lower(), scan["checked"], mins,
                   secs, scan["qualified"], skipped,
                   scan["not_found"], census_skipped, safer_calls))
            if retrying:
                summary += (" %d MCs are still waiting to retry. "
                            "Press Resume Scan and they will be "
                            "checked again." % retrying)
        if scan.get("error_message"):
            summary = scan["error_message"] + (
                " " + summary if summary else "")
        return jsonify({
            "running": user["id"] in RUNNING_SCANS,
            "current": scan["checked"], "total": scan["total"],
            "results_count": scan["qualified"],
            "error_count": scan["errors"],
            "not_found_count": scan["not_found"],
            "elapsed_seconds": elapsed, "eta_seconds": eta,
            "rate_per_min": round(rate, 1),
            "retrying": retrying, "provisional": provisional,
            "census_skipped": census_skipped,
            "safer_calls": safer_calls,
            "next_retry_in": next_retry_in, "summary": summary,
            "waiting_message": waiting_message,
            "error_message": scan.get("error_message") or "",
            "start_mc": scan["start_mc"], "end_mc": scan["end_mc"],
            "status": scan["status"],
            "can_resume": scan["status"] in ("Paused", "Stopped"),
            "recent_log": [{
                "mc_number": "MC-%s" % r["mc_number"], "status": r["status"],
                "entity": r["entity"], "power_units": r["power_units"],
                "cargo": r["cargo"], "checked_at": r["checked_at"],
                "note": r["note"]} for r in log],
        })
    finally:
        conn.close()


@app.route("/api/start-scan", methods=["POST"])
@login_required
def api_start_scan():
    user = current_user()
    expired, _ = _demo_status(user)
    if expired:
        return jsonify({"ok": False,
                        "error": _expiry_message(user)}), 403
    # H5: at most 10 scan starts per user per hour.
    if _rate_limited(("scan", user["id"]), 10, 3600):
        return jsonify({"ok": False,
                        "error": "Too many scans started. Try again later."}), 429
    # L5: the one-scan check lives in the database, not only in process
    # memory, so it holds across the 2 gunicorn workers.
    mark_stale_scans_paused(user["id"])
    conn = store.connect()
    try:
        running = conn.execute(
            "SELECT id FROM scans WHERE user_id=? AND status='running' LIMIT 1",
            (user["id"],)).fetchone()
    finally:
        conn.close()
    if running or user["id"] in RUNNING_SCANS:
        return jsonify({"ok": False, "error": "A scan is already running."}), 400
    body = request.get_json(silent=True) or {}
    try:
        start_mc = int(request.form.get("start_mc") or body.get("start_mc"))
        end_mc = int(request.form.get("end_mc") or body.get("end_mc"))
    except (AttributeError, TypeError, ValueError):
        return jsonify({"ok": False, "error": "Start and End MC are required."}), 400
    if end_mc < start_mc or end_mc - start_mc > 100000:
        return jsonify({"ok": False,
                        "error": "Range must be valid and at most 100,000 MCs."}), 400
    if _demo_scan_too_big(user, start_mc, end_mc):
        return jsonify({"ok": False,
                        "error": DEMO_SCAN_LIMIT_MESSAGE}), 403
    # H2 (2026-12-10): Demo daily quota. 10,000 MCs/day in total.
    if user["plan"] == "Demo" and not user["is_admin"]:
        used = _demo_daily_scan_used(user["id"])
        if used + (end_mc - start_mc + 1) > DEMO_DAILY_SCAN_MC:
            return jsonify({"ok": False,
                            "error": DEMO_DAILY_SCAN_MC_MESSAGE}), 403
    # Global scan cap: refuse (503 + clear message) when the server is
    # already running MAX_CONCURRENT_SCANS scans / Motus runs. The
    # slot is held by the background thread until the run ends.
    if not _acquire_scan_slot():
        return jsonify({"ok": False, "error": SCAN_BUSY_MESSAGE}), 503
    settings = get_settings(user["id"])
    cargo_types = selected_cargo(settings)
    # Scan-time Fleet Size filter from the Dashboard scan form (empty =
    # no limit on that side); stored on the scan so a resume reuses it.
    min_pu = _parse_pu(request.form.get("min_pu") or body.get("min_pu"))
    max_pu = _parse_pu(request.form.get("max_pu") or body.get("max_pu"))
    # Scan-time Commodity filter (empty / "Select All" = no filter);
    # unknown names are ignored, never stored. Stored on the scan so a
    # resume reuses the same filter.
    commodity = (request.form.get("commodity") or body.get("commodity") or "").strip()
    if commodity not in COMMODITIES:
        commodity = ""
    scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    try:
        conn = store.connect()
        try:
            cur = conn.execute(
                "INSERT INTO scans (user_id, scan_id, start_mc, end_mc, total,"
                " started_at, min_pu, max_pu, commodity, cargo_types)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (user["id"], scan_id, start_mc, end_mc, end_mc - start_mc + 1,
                 now_str(), min_pu, max_pu, commodity or None,
                 json.dumps(list(cargo_types))))
            conn.commit()
            scan_db_id = cur.lastrowid
        finally:
            conn.close()
        stop = threading.Event()
        t = threading.Thread(target=run_scan,
                             args=(user["id"], scan_db_id, scan_id, start_mc,
                                   end_mc, cargo_types, (min_pu, max_pu)),
                             kwargs={"commodity": commodity or None},
                             daemon=True)
        RUNNING_SCANS[user["id"]] = {"stop": stop, "thread": t}
        t.start()
    except Exception:
        # The run never started: give the slot back so the cap does
        # not leak, and leave the scan row for mark_stale_scans_paused.
        RUNNING_SCANS.pop(user["id"], None)
        _release_scan_slot()
        raise
    return jsonify({"ok": True, "scan_id": scan_id})


@app.route("/api/stop-scan", methods=["POST"])
@login_required
def api_stop_scan():
    user = current_user()
    if _user_rate_limited(user["id"], "scan-control", 30, 3600):
        return jsonify({"ok": False,
                        "error": "Too many requests. Try again later."}), 429
    entry = RUNNING_SCANS.get(user["id"])
    if entry:
        entry["stop"].set()
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "No scan is running."}), 400


@app.route("/api/resume-scan", methods=["POST"])
@login_required
def api_resume_scan():
    """Resume a Paused or Stopped scan from where it stopped. Only when
    the user presses Resume. A scan never resumes on its own. A
    user-stopped scan keeps status 'Stopped' (it is not a stale
    leftover, which mark_stale_scans_paused marks 'Paused'), but both
    are resumable from current_mc."""
    user = current_user()
    if _user_rate_limited(user["id"], "scan-control", 30, 3600):
        return jsonify({"ok": False,
                        "error": "Too many requests. Try again later."}), 429
    if user["id"] in RUNNING_SCANS:
        return jsonify({"ok": False, "error": "A scan is already running."}), 400
    expired, _ = _demo_status(user)
    if expired:
        return jsonify({"ok": False,
                        "error": _expiry_message(user)}), 403
    conn = store.connect()
    try:
        scan = conn.execute(
            "SELECT * FROM scans WHERE user_id=? AND status IN ('Paused', 'Stopped')"
            " ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
        if not scan:
            return jsonify({"ok": False,
                            "error": "No paused scan to resume."}), 400
        scan = dict(scan)
    finally:
        conn.close()
    if _demo_scan_too_big(user, scan["start_mc"], scan["end_mc"]):
        return jsonify({"ok": False,
                        "error": DEMO_SCAN_LIMIT_MESSAGE}), 403
    resume_from = (scan["current_mc"] or scan["start_mc"] - 1) + 1
    if resume_from > scan["end_mc"]:
        return jsonify({"ok": False,
                        "error": "That scan already finished."}), 400
    # Global scan cap (see api_start_scan): refuse when the server is
    # already running MAX_CONCURRENT_SCANS scans / Motus runs.
    if not _acquire_scan_slot():
        return jsonify({"ok": False, "error": SCAN_BUSY_MESSAGE}), 503
    # The paused scan keeps the cargo types, Fleet Size range and
    # Commodity filter it started with, even if Settings changed
    # in between. Older scans saved no cargo types, so those fall
    # back to the current settings.
    cargo_types = None
    try:
        saved_cargo = json.loads(scan.get("cargo_types") or "null")
        if isinstance(saved_cargo, list) and saved_cargo:
            cargo_types = tuple(
                c for c in saved_cargo
                if c in ("general", "fresh", "reefer")) or None
    except (TypeError, ValueError):
        cargo_types = None
    if not cargo_types:
        cargo_types = selected_cargo(get_settings(user["id"]))
    fleet = (scan.get("min_pu"), scan.get("max_pu"))
    commodity = scan.get("commodity") or None
    try:
        conn = store.connect()
        try:
            _recompute_scan_counters(conn, scan)
            conn.execute(
                "UPDATE scans SET status='running', started_at=?,"
                " duration_seconds=0, error_message=NULL WHERE id=?",
                (now_str(), scan["id"]))
            conn.commit()
        finally:
            conn.close()
        stop = threading.Event()
        t = threading.Thread(target=run_scan,
                             args=(user["id"], scan["id"], scan["scan_id"],
                                   resume_from, scan["end_mc"], cargo_types,
                                   fleet),
                             kwargs={"commodity": commodity},
                             daemon=True)
        RUNNING_SCANS[user["id"]] = {"stop": stop, "thread": t}
        t.start()
    except Exception:
        # The run never started: give the slot back (see start-scan).
        RUNNING_SCANS.pop(user["id"], None)
        _release_scan_slot()
        raise
    return jsonify({"ok": True, "scan_id": scan["scan_id"],
                    "resumed_from": resume_from})


@app.route("/api/scan-csv")
@login_required
def api_scan_csv():
    user = current_user()
    if _user_rate_limited(user["id"], "scan-csv", 30, 3600):
        return jsonify({"ok": False, "error": "Too many requests. Try again later."}), 429
    conn = store.connect()
    try:
        rows = conn.execute(
            "SELECT * FROM carriers WHERE user_id=? AND source='scan'"
            " ORDER BY mc_number", (user["id"],)).fetchall()
        return _carriers_csv([carrier_dict(r) for r in rows],
                             "qualified-carriers.csv")
    finally:
        conn.close()


def _full_address(c):
    """Full address for CSV export: street + city + state, skipping
    empty parts, joined with commas."""
    parts = [p.strip() for p in (c.get("address_line1") or "",
                                 c.get("city") or "",
                                 c.get("state") or "") if p.strip()]
    return ", ".join(parts)


def _carriers_csv(carriers, filename):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["MC", "Legal Name", "Phone Number", "Address", "DBA"])
    for c in carriers:
        # L4: every cell goes through _csv_safe so a legal name / phone /
        # address starting with = + - @ cannot become a spreadsheet formula.
        w.writerow([_csv_safe("MC-%s" % c["mc_number"]),
                    _csv_safe(c.get("legal_name") or ""),
                    _csv_safe(c.get("phone") or ""),
                    _csv_safe(_full_address(c)),
                    _csv_safe(c.get("dba_name") or "")])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=%s" % filename})


# ---------------------------------------------------------------- carriers

def _parse_commodities(args):
    """Repeated ?commodity= params and/or comma-separated values ->
    list of known commodity names, de-duplicated, order preserved.
    Unknown names are dropped."""
    seen = set()
    out = []
    for v in args.getlist("commodity"):
        for x in (v or "").split(","):
            x = x.strip()
            if x and x not in seen and x in COMMODITIES:
                seen.add(x)
                out.append(x)
    return out


def _parse_pu(value):
    """Fleet-size bound: non-negative int, or None when empty/invalid
    (empty means no limit on that side). Accepts strings (form/query)
    and JSON numbers."""
    try:
        n = int(str(value or "").strip())
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _fleet_in_range(power_units, min_pu, max_pu):
    """Scan-time Fleet Size filter: True when the carrier's power units
    sit inside [min_pu, max_pu] (a None bound means no limit on that
    side). A carrier with unknown power units cannot be shown to be in
    range, so it does not qualify while any bound is set."""
    if min_pu is None and max_pu is None:
        return True
    pu = _parse_pu(power_units)
    if pu is None:
        return False
    if min_pu is not None and pu < min_pu:
        return False
    if max_pu is not None and pu > max_pu:
        return False
    return True


def _carrier_filters(args):
    return {
        "q": (args.get("q") or "").strip(),
        "state": (args.get("state") or "").strip().upper(),
        "cargo": (args.get("cargo") or "").strip().lower(),
        "commodities": _parse_commodities(args),
        "sort": (args.get("sort") or "mc").strip(),
        "starred": args.get("starred") == "1",
        # History per-scan link: only carriers from this scan/run.
        "scan_id": (args.get("scan_id") or "").strip(),
    }


def _export_args(args, f):
    """Query args for the Export CSV link, minus 'export'. Keeping all
    repeated ?commodity= values (request.args.items() keeps only the first)."""
    out = {k: v for k, v in args.items() if k != "export"}
    if f["commodities"]:
        out["commodity"] = f["commodities"]
    return out


def _query_carriers(user_id, source, f):
    conn = store.connect()
    try:
        sql = "SELECT * FROM carriers WHERE user_id=? AND source=?"
        params = [user_id, source]
        if f["state"]:
            sql += " AND state=?"
            params.append(f["state"])
        if f["cargo"]:
            sql += " AND cargo_categories LIKE ? ESCAPE '\\'"
            params.append('%"' + _like_escape(f["cargo"]) + '"%')
        if f["starred"]:
            sql += " AND starred=1"
        if f.get("scan_id"):
            sql += " AND scan_id=?"
            params.append(f["scan_id"])
        if f["q"]:
            sql += (" AND (legal_name LIKE ? ESCAPE '\\' OR mc_number LIKE ?"
                    " ESCAPE '\\' OR phone LIKE ? ESCAPE '\\' OR city LIKE ?"
                    " ESCAPE '\\')")
            like = "%" + _like_escape(f["q"]) + "%"
            params += [like, like, like, like]
        order = {"mc": "CAST(mc_number AS INTEGER)",
                 "name": "legal_name", "state": "state, legal_name",
                 "pu": "CAST(power_units AS INTEGER) DESC"}.get(f["sort"], "CAST(mc_number AS INTEGER)")
        sql += " ORDER BY " + order
        rows = [carrier_dict(r) for r in conn.execute(sql, params).fetchall()]
        if f["commodities"]:
            rows = filter_carriers_by_commodity(rows, f["commodities"])
        states = [r["state"] for r in conn.execute(
            "SELECT DISTINCT state FROM carriers WHERE user_id=? AND source=?"
            " AND state != '' ORDER BY state", (user_id, source)).fetchall()]
        return rows, states
    finally:
        conn.close()


def _qualified_page(user, source, title, endpoint, csv_name):
    """Shared Qualified / Motus Qualified / Register Qualified page.
    CSV export is the FULL filtered set (that is its purpose); the
    HTML list is paginated (PAGE_SIZE per page, ?page=, prev/next
    links keep every filter)."""
    f = _carrier_filters(request.args)
    rows, states = _query_carriers(user["id"], source, f)
    if request.args.get("export") == "csv":
        return _carriers_csv(rows, csv_name)
    page_rows, total, pages, page = _paginate_rows(
        rows, _page_number(request.args))
    export_args = _export_args(request.args, f)
    prev_url, next_url = _page_links(endpoint, export_args, page, pages)
    return render_template("qualified.html", user=user, rows=page_rows,
                           states=states, f=f,
                           commodities=commodity_names(),
                           commodity_trucks={c: equipment_label(c)
                                             for c in commodity_names()},
                           title=title, source=source, total=total,
                           page=page, pages=pages, prev_url=prev_url,
                           next_url=next_url,
                           export_url=url_for(endpoint, export="csv",
                                              **export_args))


@app.route("/qualified")
@login_required
def qualified():
    user = current_user()
    return _qualified_page(user, "scan", "Qualified Carriers",
                           "qualified", "qualified-carriers.csv")


@app.route("/api/carrier/<int:cid>/star", methods=["POST"])
@login_required
def api_star(cid):
    user = current_user()
    if _user_rate_limited(user["id"], "carrier-star", 120, 3600):
        return jsonify({"ok": False, "error": "Too many requests. Try again later."}), 429
    conn = store.connect()
    try:
        row = conn.execute("SELECT * FROM carriers WHERE id=? AND user_id=?",
                           (cid, user["id"])).fetchone()
        if not row:
            return jsonify({"ok": False}), 404
        conn.execute("UPDATE carriers SET starred=? WHERE id=?",
                     (0 if row["starred"] else 1, cid))
        conn.commit()
        return jsonify({"ok": True, "starred": 0 if row["starred"] else 1})
    finally:
        conn.close()


@app.route("/api/carrier/<int:cid>/call-status", methods=["POST"])
@login_required
def api_call_status(cid):
    user = current_user()
    if _user_rate_limited(user["id"], "carrier-call", 120, 3600):
        return jsonify({"ok": False, "error": "Too many requests. Try again later."}), 429
    status = (request.json or {}).get("status", "none")
    if status not in ("call", "callback", "dnc", "none"):
        return jsonify({"ok": False}), 400
    conn = store.connect()
    try:
        row = conn.execute("SELECT * FROM carriers WHERE id=? AND user_id=?",
                           (cid, user["id"])).fetchone()
        if not row:
            return jsonify({"ok": False}), 404
        calls = row["calls"] + (1 if status == "call" else 0)
        conn.execute("UPDATE carriers SET call_status=?, calls=? WHERE id=?",
                     (status, calls, cid))
        conn.commit()
        return jsonify({"ok": True, "calls": calls})
    finally:
        conn.close()


# ---------------------------------------------------------------- motus

@app.route("/motus-search", methods=["GET", "POST"])
@login_required
def motus_search():
    return _motus_page("motus", "Motus Search")


@app.route("/motus-register-search", methods=["GET", "POST"])
@login_required
def motus_register_search():
    return _motus_page("register", "Motus Register Search")


def _motus_page(kind, title):
    user = current_user()
    if request.method == "POST":
        expired, _ = _demo_status(user)
        if expired:
            flash(_expiry_message(user))
            return redirect(request.path)
        # H5: at most 10 Motus runs per user per hour.
        if _rate_limited(("motus", user["id"]), 10, 3600):
            flash("Too many Motus runs started. Try again later.")
            return redirect(request.path)
        # L5: the one-run check lives in the database, not only in process
        # memory, so it holds across the 2 gunicorn workers.
        conn = store.connect()
        try:
            stale = conn.execute(
                "SELECT id FROM motus_runs WHERE user_id=? AND status='running'"
                " LIMIT 1", (user["id"],)).fetchone()
            if stale and user["id"] not in RUNNING_MOTUS:
                conn.execute("UPDATE motus_runs SET status='Stopped'"
                             " WHERE id=?", (stale["id"],))
                conn.commit()
                stale = None
        finally:
            conn.close()
        if stale or user["id"] in RUNNING_MOTUS:
            flash("A Motus run is already in progress.")
            return redirect(request.path)
        raw = request.form.get("usdots") or ""
        usdots = sorted({re.sub(r"\D", "", x) for x in re.split(r"[\s,;]+", raw) if x.strip()})
        usdots = [u for u in usdots if u]
        if not usdots:
            flash("Paste at least one USDOT number.")
            return redirect(request.path)
        if len(usdots) > 5000:
            flash("At most 5,000 USDOTs per run.")
            return redirect(request.path)
        # H2 (2026-12-10): Demo daily quota. 500 Motus USDOTs/day total.
        if user["plan"] == "Demo" and not user["is_admin"]:
            if _demo_daily_motus_used(user["id"]) + len(usdots) \
                    > DEMO_DAILY_MOTUS:
                flash(DEMO_DAILY_MOTUS_MESSAGE)
                return redirect(request.path)
        # Global scan cap (see api_start_scan): refuse when the server
        # is already running MAX_CONCURRENT_SCANS scans / Motus runs.
        if not _acquire_scan_slot():
            flash(SCAN_BUSY_MESSAGE)
            return redirect(request.path)
        settings = get_settings(user["id"])
        try:
            conn = store.connect()
            try:
                cur = conn.execute(
                    "INSERT INTO motus_runs (user_id, kind, label, total, created_at)"
                    " VALUES (?,?,?,?,?)",
                    (user["id"], kind,
                     "%s USDOTs pasted" % len(usdots), len(usdots), now_str()))
                conn.commit()
                run_db_id = cur.lastrowid
            finally:
                conn.close()
            stop = threading.Event()
            t = threading.Thread(target=run_motus,
                                 args=(user["id"], run_db_id, kind, usdots,
                                       selected_cargo(settings)), daemon=True)
            RUNNING_MOTUS[user["id"]] = {"stop": stop, "thread": t}
            t.start()
        except Exception:
            # The run never started: give the slot back (see start-scan).
            RUNNING_MOTUS.pop(user["id"], None)
            _release_scan_slot()
            raise
        return redirect(request.path)
    conn = store.connect()
    try:
        runs = conn.execute(
            "SELECT * FROM motus_runs WHERE user_id=? AND kind=? ORDER BY id DESC LIMIT 10",
            (user["id"], kind)).fetchall()
        log = conn.execute(
            "SELECT * FROM scan_log WHERE user_id=? AND scan_id LIKE 'motus-%'"
            " ORDER BY id DESC LIMIT 25", (user["id"],)).fetchall()
        return render_template("motus.html", user=user, title=title, kind=kind,
                               runs=[dict(r) for r in runs],
                               log=[dict(r) for r in log],
                               running=user["id"] in RUNNING_MOTUS)
    finally:
        conn.close()


@app.route("/api/motus-status")
@login_required
def api_motus_status():
    user = current_user()
    if _user_rate_limited(user["id"], "motus-status", 180, 60):
        return jsonify({"ok": False, "error": "Too many requests. Try again later."}), 429
    kind = request.args.get("kind", "motus")
    conn = store.connect()
    try:
        run = conn.execute(
            "SELECT * FROM motus_runs WHERE user_id=? AND kind=? ORDER BY id DESC LIMIT 1",
            (user["id"], kind)).fetchone()
        if not run:
            return jsonify({"running": False, "checked": 0, "total": 0,
                            "qualified": 0, "errors": 0})
        run = dict(run)
        log = conn.execute(
            "SELECT * FROM scan_log WHERE user_id=? AND scan_id=? "
            "ORDER BY id DESC LIMIT 25", (user["id"], "motus-%s" % run["id"])).fetchall()
        return jsonify({
            "running": user["id"] in RUNNING_MOTUS,
            "checked": run["checked"], "total": run["total"],
            "qualified": run["qualified"], "errors": run["errors"],
            "status": run["status"],
            "recent_log": [{
                "mc_number": "MC-%s" % r["mc_number"], "status": r["status"],
                "entity": r["entity"], "power_units": r["power_units"],
                "cargo": r["cargo"], "checked_at": r["checked_at"],
                "note": r["note"]} for r in log]})
    finally:
        conn.close()


@app.route("/api/motus-stop", methods=["POST"])
@login_required
def api_motus_stop():
    user = current_user()
    if _user_rate_limited(user["id"], "motus-stop", 30, 3600):
        return jsonify({"ok": False, "error": "Too many requests. Try again later."}), 429
    entry = RUNNING_MOTUS.get(user["id"])
    if entry:
        entry["stop"].set()
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "No Motus run is running."}), 400


@app.route("/motus-qualified")
@login_required
def motus_qualified():
    user = current_user()
    return _qualified_page(user, "motus", "Motus Qualified",
                           "motus_qualified", "motus-qualified.csv")


@app.route("/register-qualified")
@login_required
def register_qualified():
    user = current_user()
    return _qualified_page(user, "register", "Register Qualified",
                           "register_qualified", "register-qualified.csv")


# ---------------------------------------------------------------- restarted / saved / notes / pickup lines

@app.route("/restarted-search")
@login_required
def restarted():
    user = current_user()
    conn = store.connect()
    try:
        rows = conn.execute(
            "SELECT mc_number, authority_status, checked_at FROM check_history"
            " WHERE user_id=? ORDER BY mc_number, id", (user["id"],)).fetchall()
        by_mc = {}
        for r in rows:
            by_mc.setdefault(r["mc_number"], []).append(r)
        restarted = []
        for mc, hist in by_mc.items():
            auths = [h["authority_status"] or "" for h in hist]
            ever_not_auth = any(a and not a.upper().startswith("AUTHORIZED FOR")
                                for a in auths)
            last_auth = auths[-1] if auths else ""
            if ever_not_auth and last_auth.upper().startswith("AUTHORIZED FOR"):
                carrier = conn.execute(
                    "SELECT * FROM carriers WHERE user_id=? AND mc_number=?"
                    " ORDER BY id DESC LIMIT 1", (user["id"], mc)).fetchone()
                restarted.append({
                    "mc_number": mc,
                    "carrier": carrier_dict(carrier) if carrier else None,
                    "history": ["%s. %s" % (h["checked_at"],
                                              h["authority_status"] or "None")
                                for h in hist],
                })
        if request.args.get("export") == "csv":
            carriers = [r["carrier"] for r in restarted if r["carrier"]]
            return _carriers_csv(carriers, "restarted-carriers.csv")
        return render_template("restarted.html", user=user, rows=restarted)
    finally:
        conn.close()


@app.route("/saved")
@login_required
def saved():
    user = current_user()
    conn = store.connect()
    try:
        rows = [carrier_dict(r) for r in conn.execute(
            "SELECT * FROM carriers WHERE user_id=? AND starred=1"
            " ORDER BY CAST(mc_number AS INTEGER)", (user["id"],)).fetchall()]
        if request.args.get("export") == "csv":
            return _carriers_csv(rows, "saved-carriers.csv")
        return render_template("saved.html", user=user, rows=rows,
                               commodities=commodity_names())
    finally:
        conn.close()


@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    user = current_user()
    if request.method == "POST":
        # L7: at most 60 note writes/hour per user.
        if _user_rate_limited(user["id"], "notes-write", 60, 3600):
            flash("Too many notes added. Try again later.")
            return redirect(url_for("notes"))
        # M7: sane length caps on free-text fields.
        mc_number = (request.form.get("mc_number") or "").strip()[:20]
        title = (request.form.get("title") or "").strip()[:200]
        text = (request.form.get("text") or "").strip()
        tags = (request.form.get("tags") or "").strip()[:200]
        if len(text) > 5000:
            flash("Note text is too long. At most 5,000 characters.")
            return redirect(url_for("notes"))
        conn = store.connect()
        try:
            # Audit fix 10: whitelist the priority. Anything else falls
            # back to Normal instead of being stored verbatim.
            priority = request.form.get("priority") or "Normal"
            if priority not in ("Low", "Normal", "High", "Urgent"):
                priority = "Normal"
            conn.execute(
                "INSERT INTO notes (user_id, mc_number, title, text, tags, priority,"
                " reminder_date, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (user["id"], mc_number, title, text, tags,
                 priority,
                 request.form.get("reminder_date") or "", now_str()))
            conn.commit()
        finally:
            conn.close()
        return redirect(url_for("notes"))
    conn = store.connect()
    try:
        rows = conn.execute(
            "SELECT * FROM notes WHERE user_id=? ORDER BY id DESC",
            (user["id"],)).fetchall()
        return render_template("notes.html", user=user,
                               rows=[dict(r) for r in rows], edit_note=None)
    finally:
        conn.close()


@app.route("/notes/<int:nid>/edit", methods=["GET", "POST"])
@login_required
def edit_note(nid):
    """Edit a note. Same ownership scoping and field caps as create."""
    user = current_user()
    conn = store.connect()
    try:
        row = conn.execute("SELECT * FROM notes WHERE id=? AND user_id=?",
                           (nid, user["id"])).fetchone()
        if not row:
            abort(404)
        if request.method == "POST":
            mc_number = (request.form.get("mc_number") or "").strip()[:20]
            title = (request.form.get("title") or "").strip()[:200]
            text = (request.form.get("text") or "").strip()
            tags = (request.form.get("tags") or "").strip()[:200]
            if len(text) > 5000:
                flash("Note text is too long. At most 5,000 characters.")
                return redirect(url_for("edit_note", nid=nid))
            priority = request.form.get("priority") or "Normal"
            if priority not in ("Low", "Normal", "High", "Urgent"):
                priority = "Normal"
            conn.execute(
                "UPDATE notes SET mc_number=?, title=?, text=?, tags=?,"
                " priority=?, reminder_date=? WHERE id=? AND user_id=?",
                (mc_number, title, text, tags, priority,
                 request.form.get("reminder_date") or "", nid, user["id"]))
            conn.commit()
            flash("Note saved.")
            return redirect(url_for("notes"))
        rows = conn.execute(
            "SELECT * FROM notes WHERE user_id=? ORDER BY id DESC",
            (user["id"],)).fetchall()
        return render_template("notes.html", user=user,
                               rows=[dict(r) for r in rows],
                               edit_note=dict(row))
    finally:
        conn.close()


@app.route("/notes/<int:nid>/delete", methods=["POST"])
@login_required
def delete_note(nid):
    user = current_user()
    conn = store.connect()
    try:
        conn.execute("DELETE FROM notes WHERE id=? AND user_id=?", (nid, user["id"]))
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("notes"))


@app.route("/pickup-lines")
@login_required
def pickup_lines():
    user = current_user()
    category = (request.args.get("category") or "").strip()
    q = (request.args.get("q") or "").strip().lower()
    # Built-in lines (tags) plus owner-added custom lines from the DB.
    lines = [{"tags": list(tags), "text": t, "custom_id": None}
             for tags, t in lines_for(category if category in CATEGORIES else None)]
    conn = store.connect()
    try:
        custom = conn.execute(
            "SELECT * FROM custom_pickup_lines ORDER BY id").fetchall()
    finally:
        conn.close()
    for row in custom:
        tags = [c.strip() for c in (row["categories"] or "").split(",") if c.strip()]
        if category and category in CATEGORIES and category not in tags:
            continue
        lines.append({"tags": tags, "text": row["line"],
                      "custom_id": row["id"]})
    if q:
        lines = [ln for ln in lines
                 if q in ln["text"].lower()
                 or any(q in tag.lower() for tag in ln["tags"])]
    return render_template("pickup_lines.html", user=user, lines=lines,
                           categories=CATEGORIES,
                           category_groups=CATEGORY_GROUPS,
                           category=category, q=q)


@app.route("/pickup-lines/add", methods=["POST"])
@admin_required
def add_pickup_line():
    """Owner-only: add a custom pickup line with one or more categories.

    There was no add-line form before. Built-in lines live in
    pickup_lines.py and only change with a deploy. Custom lines live
    in the custom_pickup_lines table so the owner can add them at
    runtime; they show on the page alongside the built-ins.
    """
    user = current_user()
    text = (request.form.get("line") or "").strip()
    cats = [c for c in request.form.getlist("categories") if c in CATEGORIES]
    if not text:
        flash("Write the line first. The text was empty.")
        return redirect(url_for("pickup_lines"))
    if len(text) > 500:
        flash("That line is too long. At most 500 characters.")
        return redirect(url_for("pickup_lines"))
    if not cats:
        flash("Pick at least one category for the line.")
        return redirect(url_for("pickup_lines"))
    conn = store.connect()
    try:
        conn.execute(
            "INSERT INTO custom_pickup_lines (user_id, categories, line,"
            " created_at) VALUES (?,?,?,?)",
            (user["id"], ",".join(cats), text, now_str()))
        conn.commit()
    finally:
        conn.close()
    flash("Line added under %s." % ", ".join(cats))
    return redirect(url_for("pickup_lines", category=cats[0]))


@app.route("/pickup-lines/delete/<int:lid>", methods=["POST"])
@admin_required
def delete_pickup_line(lid):
    """Owner-only: delete a custom (owner-added) line. Built-in lines
    live in pickup_lines.py and cannot be deleted from the page."""
    conn = store.connect()
    try:
        conn.execute("DELETE FROM custom_pickup_lines WHERE id=?", (lid,))
        conn.commit()
    finally:
        conn.close()
    return redirect(url_for("pickup_lines"))


@app.route("/cargo-guide")
@login_required
def cargo_guide():
    """Cargo Type Guide: pick a truck, see the commodities it hauls.

    Each commodity links to the Qualified page filtered by it, so the
    guide is actionable. Unknown ?equipment= values fall back to All.
    """
    user = current_user()
    equipment = (request.args.get("equipment") or "").strip()
    if equipment not in EQUIPMENT_COMMODITIES:
        equipment = ""
    guide = {eq: sorted(comms)
             for eq, comms in EQUIPMENT_COMMODITIES.items()}
    return render_template("cargo_guide.html", user=user,
                           equipment_list=sorted(guide.keys()),
                           guide=guide, equipment=equipment)


# ---------------------------------------------------------------- history / errors / reports / settings / about

@app.route("/history")
@login_required
def history():
    user = current_user()
    conn = store.connect()
    try:
        # Paginated (PAGE_SIZE per page, ?page=): both the scans table
        # and the Motus runs table share the page. One page of each.
        total_scans = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE user_id=?",
            (user["id"],)).fetchone()[0]
        total_runs = conn.execute(
            "SELECT COUNT(*) FROM motus_runs WHERE user_id=?",
            (user["id"],)).fetchone()[0]
        pages = max(1, (max(total_scans, total_runs) + PAGE_SIZE - 1)
                    // PAGE_SIZE)
        page = min(_page_number(request.args), pages)
        off = (page - 1) * PAGE_SIZE
        scans = conn.execute(
            "SELECT * FROM scans WHERE user_id=? ORDER BY id DESC"
            " LIMIT ? OFFSET ?", (user["id"], PAGE_SIZE, off)).fetchall()
        runs = conn.execute(
            "SELECT * FROM motus_runs WHERE user_id=? ORDER BY id DESC"
            " LIMIT ? OFFSET ?", (user["id"], PAGE_SIZE, off)).fetchall()
        prev_url, next_url = _page_links("history", request.args,
                                         page, pages)
        return render_template("history.html", user=user,
                               scans=[dict(r) for r in scans],
                               runs=[dict(r) for r in runs],
                               total_scans=total_scans, total_runs=total_runs,
                               page=page, pages=pages,
                               prev_url=prev_url, next_url=next_url)
    finally:
        conn.close()


@app.route("/errors")
@login_required
def errors_page():
    """Waiting checks. Opening this page queues any old error MCs
    and starts the background recheck, so nobody has to press
    Retry. Each row shows the reason in plain words, how many
    tries it has had, and when the next try is due."""
    user = current_user()
    _start_auto_recheck(user["id"])
    conn = store.connect()
    try:
        total = conn.execute(
            "SELECT COUNT(*) FROM pending_checks WHERE user_id=?",
            (user["id"],)).fetchone()[0]
        pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(_page_number(request.args), pages)
        off = (page - 1) * PAGE_SIZE
        rows = conn.execute(
            "SELECT * FROM pending_checks WHERE user_id=?"
            " ORDER BY id DESC LIMIT ? OFFSET ?",
            (user["id"], PAGE_SIZE, off)).fetchall()
        prev_url, next_url = _page_links("errors_page", request.args,
                                         page, pages)
        out = []
        for r in rows:
            d = dict(r)
            d["mc_number"] = d["identifier"]
            d["error"] = d["reason"] or ""
            d["checked_at"] = d["updated_at"]
            d["next_retry_in"] = max(
                0, int((d["next_retry_at"] or 0) - time.time()))
            census = None
            try:
                census = json.loads(d["census_json"] or "null")
            except (TypeError, ValueError):
                census = None
            d["census"] = census
            out.append(d)
        return render_template("errors.html", user=user,
                               rows=out, total=total,
                               page=page, pages=pages,
                               prev_url=prev_url, next_url=next_url)
    finally:
        conn.close()


@app.route("/errors/clear", methods=["POST"])
@login_required
def clear_errors():
    """Clear every waiting check for this user at once."""
    user = current_user()
    conn = store.connect()
    try:
        cur = conn.execute(
            "DELETE FROM pending_checks WHERE user_id=?",
            (user["id"],))
        conn.execute("DELETE FROM error_mcs WHERE user_id=?",
                     (user["id"],))
        conn.commit()
        flash("Cleared %d waiting check%s." % (
            cur.rowcount, "" if cur.rowcount == 1 else "s"))
    finally:
        conn.close()
    return redirect(url_for("errors_page"))


@app.route("/errors/<int:eid>/retry", methods=["POST"])
@login_required
def retry_error(eid):
    """Try this waiting check right now instead of at its next
    scheduled time. The background recheck does the work."""
    user = current_user()
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT * FROM pending_checks WHERE id=? AND user_id=?",
            (eid, user["id"])).fetchone()
        if not row:
            # An old error row that has not been queued yet.
            _queue_legacy_errors(user["id"])
            row = conn.execute(
                "SELECT * FROM pending_checks WHERE user_id=?"
                " ORDER BY id LIMIT 1", (user["id"],)).fetchone()
            if not row:
                abort(404)
        conn.execute(
            "UPDATE pending_checks SET next_retry_at=0 WHERE id=?",
            (row["id"],))
        conn.commit()
        label = row["identifier"]
    finally:
        conn.close()
    _start_auto_recheck(user["id"])
    flash("MC-%s is being checked again now. It will leave this "
          "list as soon as SAFER answers." % label)
    return redirect(url_for("errors_page"))


def _daily_chart_svg(daily):
    """Server-side SVG chart: scans per day + qualification rate.

    `daily` is chronological [{d, checked, qualified},..]. Bars show
    MCs scanned (blue) and qualified (green) per day; the red line is
    the qualification rate (right axis, 0-100%). Pure SVG, no JS and
    no new dependency, so it renders under any CSP. Returns "" when
    there is nothing to chart.
    """
    rows = [{"d": r["d"], "checked": int(r["checked"] or 0),
             "qualified": int(r["qualified"] or 0)} for r in daily]
    if not rows:
        return ""
    for r in rows:
        r["rate"] = (r["qualified"] / r["checked"] * 100
                     if r["checked"] else 0)
    w, h = 680, 260
    left, right, top, bottom = 38, 34, 16, 28
    pw, ph = w - left - right, h - top - bottom
    n = len(rows)
    max_v = max(r["checked"] for r in rows) or 1
    slot = pw / n
    bar_w = min(22, slot * 0.32)

    def y_count(v):
        return top + ph - v / max_v * ph

    def y_rate(pct):
        return top + ph - pct / 100 * ph

    parts = ['<svg viewBox="0 0 %d %d" width="100%%" role="img" '
             'aria-label="Scans per day chart" '
             'class="chart-svg">'
             % (w, h)]
    # Gridlines + left (count) axis labels.
    for frac, lab in ((0, "0"), (0.5, str(max_v // 2)),
                      (1, str(max_v))):
        y = top + ph - frac * ph
        parts.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" '
                     'class="chart-grid" stroke-width="1"/>' % (left, y, w - right, y))
        parts.append('<text x="%d" y="%.1f" font-size="10" class="chart-label" '
                     'text-anchor="end">%s</text>' % (left - 5, y + 3, lab))
    # Right (rate %) axis labels.
    for pct in (0, 50, 100):
        y = y_rate(pct)
        parts.append('<text x="%d" y="%.1f" font-size="10" class="chart-rate-label" '
                     'text-anchor="start">%d%%</text>' % (w - right + 5, y + 3, pct))
    for i, r in enumerate(rows):
        cx = left + slot * i + slot / 2
        x1 = cx - bar_w - 1
        x2 = cx + 1
        yc, yq = y_count(r["checked"]), y_count(r["qualified"])
        parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" '
                     'class="chart-bar-scanned"><title>%s: %d scanned</title></rect>'
                     % (x1, yc, bar_w, top + ph - yc,
                        html.escape(r["d"]), r["checked"]))
        parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" '
                     'class="chart-bar-qualified"><title>%s: %d qualified</title></rect>'
                     % (x2, yq, bar_w, top + ph - yq,
                        html.escape(r["d"]), r["qualified"]))
        parts.append('<text x="%.1f" y="%d" font-size="10" class="chart-label" '
                     'text-anchor="middle">%s</text>'
                     % (cx, h - 8, html.escape(r["d"][5:])))
    pts = " ".join("%.1f,%.1f" % (left + slot * i + slot / 2, y_rate(r["rate"]))
                   for i, r in enumerate(rows))
    parts.append('<polyline points="%s" fill="none" class="chart-rate-line" '
                 'stroke-width="2"/>' % pts)
    for i, r in enumerate(rows):
        cx = left + slot * i + slot / 2
        parts.append('<circle cx="%.1f" cy="%.1f" r="3" class="chart-rate-dot">'
                     '<title>%s: %.0f%% qualified</title></circle>'
                     % (cx, y_rate(r["rate"]), html.escape(r["d"]), r["rate"]))
    parts.append('</svg>')
    return "".join(parts)


@app.route("/reports")
@login_required
def reports():
    user = current_user()
    conn = store.connect()
    try:
        totals = conn.execute(
            "SELECT COUNT(*) scans, COALESCE(SUM(checked),0) checked,"
            " COALESCE(SUM(qualified),0) qualified, COALESCE(SUM(errors),0) errors"
            " FROM scans WHERE user_id=?", (user["id"],)).fetchone()
        carriers = conn.execute(
            "SELECT cargo_categories, state FROM carriers WHERE user_id=?",
            (user["id"],)).fetchall()
        cargo_tally = {"general": 0, "fresh": 0, "reefer": 0}
        state_tally = {}
        for c in carriers:
            for cat in json.loads(c["cargo_categories"] or "[]"):
                if cat in cargo_tally:
                    cargo_tally[cat] += 1
            if c["state"]:
                state_tally[c["state"]] = state_tally.get(c["state"], 0) + 1
        daily = conn.execute(
            "SELECT substr(started_at,1,10) d, SUM(checked) checked,"
            " SUM(qualified) qualified FROM scans WHERE user_id=?"
            " GROUP BY d ORDER BY d DESC LIMIT 14", (user["id"],)).fetchall()
        saved = conn.execute(
            "SELECT COUNT(*) c FROM carriers WHERE user_id=? AND starred=1",
            (user["id"],)).fetchone()["c"]
        checked = totals["checked"] or 0
        qualified = totals["qualified"] or 0
        rate = round(qualified / checked * 100, 1) if checked else 0
        daily_rows = [dict(r) for r in daily]
        chart_svg = _daily_chart_svg(list(reversed(daily_rows)))
        return render_template(
            "reports.html", user=user, checked=checked, qualified=qualified,
            errors=totals["errors"] or 0, rate=rate, cargo_tally=cargo_tally,
            top_states=sorted(state_tally.items(), key=lambda kv: -kv[1])[:10],
            daily=daily_rows, saved=saved, chart_svg=chart_svg)
    finally:
        conn.close()


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    user = current_user()
    settings = get_settings(user["id"])
    message = ""
    password_changed = False
    demo_expired, demo_days_left = _demo_status(dict(user))
    # L7: at most 60 settings writes/hour per user.
    if request.method == "POST" and _user_rate_limited(
            user["id"], "settings-write", 60, 3600):
        return render_template(
            "settings.html", user=user, settings=settings,
            message="Too many setting changes. Try again later.",
            demo_expired=demo_expired, demo_days_left=demo_days_left,
            access_end_date=_format_access_end(_access_expiry(dict(user))))
    if request.method == "POST":
        section = request.form.get("section", "appearance")
        conn = store.connect()
        try:
            if section == "appearance":
                # Audit fix 10: whitelist the allowed values. Anything
                # else falls back to the default instead of being stored.
                # Layout/Sidebar were removed: no compact/collapsed CSS
                # exists, so they were dead settings. Only Theme is
                # saved, and base.html applies it on every page load.
                theme = request.form.get("theme") or "Light"
                if theme not in ("Light", "Dark", "System"):
                    theme = "Light"
                conn.execute(
                    "UPDATE settings SET theme=? WHERE user_id=?",
                    (theme, user["id"]))
                message = "Appearance saved."
            elif section == "notifications":
                conn.execute(
                    "UPDATE settings SET notify_email=?, notify_scan=?,"
                    " notify_qualified=?, notify_weekly=? WHERE user_id=?",
                    (1 if request.form.get("notify_email") else 0,
                     1 if request.form.get("notify_scan") else 0,
                     1 if request.form.get("notify_qualified") else 0,
                     1 if request.form.get("notify_weekly") else 0,
                     user["id"]))
                message = "Notification settings saved."
            elif section == "password":
                cur = request.form.get("current_password") or ""
                new = request.form.get("new_password") or ""
                if not check_password_hash(user["password_hash"], cur):
                    message = "Current password is incorrect."
                elif len(new) < MIN_PASSWORD_LEN or len(new) > 128:
                    message = "New password must be %d to 128 characters." % MIN_PASSWORD_LEN
                else:
                    conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                                 (generate_password_hash(new), user["id"]))
                    message = "Password changed."
                    password_changed = True
            conn.commit()
        finally:
            conn.close()
        if password_changed:
            # M2: changing the password kills all other sessions. (Done
            # after commit, on a fresh connection. The settings
            # connection above still holds a write lock here.)
            _bump_session_version(user["id"])
            session["sv"] = user["session_version"] + 1
        settings = get_settings(user["id"])
    demo_expired, demo_days_left = _demo_status(dict(user))
    return render_template("settings.html", user=user, settings=settings,
                           message=message, demo_expired=demo_expired,
                           demo_days_left=demo_days_left,
                           access_end_date=_format_access_end(
                               _access_expiry(dict(user))))


@app.route("/settings/export")
@login_required
def export_data():
    user = current_user()
    # L7: full data export, at most 10/hour per user.
    if _user_rate_limited(user["id"], "data-export", 10, 3600):
        return jsonify({"ok": False,
                        "error": "Too many exports. Try again later."}), 429
    conn = store.connect()
    try:
        data = {}
        for table in ("scans", "carriers", "notes", "error_mcs", "motus_runs",
                      "check_history"):
            data[table] = [dict(r) for r in conn.execute(
                "SELECT * FROM %s WHERE user_id=?" % table, (user["id"],)).fetchall()]
        return Response(json.dumps(data, indent=2), mimetype="application/json",
                        headers={"Content-Disposition":
                                 "attachment; filename=roadx-data-export.json"})
    finally:
        conn.close()


@app.route("/settings/delete-account", methods=["POST"])
@login_required
def delete_account():
    user = current_user()
    if user["is_admin"]:
        # Same style as the block guard: the admin account cannot be
        # deleted (there would be nobody left to administer the site).
        flash("Admin accounts cannot be deleted.")
        return redirect(url_for("settings_page"))
    # M4 (2026-12-10): deleting an account needs the current password.     # a stolen session alone must not be able to wipe the account.
    password = request.form.get("password") or ""
    if not check_password_hash(user["password_hash"], password):
        flash("Current password is incorrect. Your account was not deleted.")
        return redirect(url_for("settings_page"))
    conn = store.connect()
    try:
        _delete_user_data(conn, user["id"])
        conn.commit()
    finally:
        conn.close()
    session.clear()
    # Mark the fresh session: a retry of the same delete form (its CSRF
    # token died with the old session) is recognised in the 403 handler
    # as "already deleted" instead of a scary session-expired error.
    # _login_user clears the session on the next login, so this flag
    # never survives into a new account session.
    session["account_deleted"] = True
    flash("Your account has been deleted.")
    return redirect(url_for("login"))


@app.route("/about")
@login_required
def about():
    return render_template("about.html", user=current_user())


@app.route("/api/reference")
@login_required
def api_reference():
    if _user_rate_limited(current_user()["id"], "api-reference", 60, 60):
        return jsonify({"ok": False,
                        "error": "Too many requests. Try again later."}), 429
    # "category" is the primary (first) tag, kept for backward
    # compatibility; "categories" is the full tag list.
    lines = [{"categories": list(tags), "category": tags[0], "line": t}
             for tags, t in PICKUP_LINES]
    conn = store.connect()
    try:
        custom = conn.execute(
            "SELECT * FROM custom_pickup_lines ORDER BY id").fetchall()
    finally:
        conn.close()
    for row in custom:
        tags = [c.strip() for c in (row["categories"] or "").split(",")
                if c.strip()]
        lines.append({"categories": tags,
                      "category": tags[0] if tags else "",
                      "line": row["line"]})
    return jsonify({
        "commodities": COMMODITIES,
        "commodity_names": commodity_names(),
        "pickup_lines": lines,
    })


# ---------------------------------------------------------------- admin

@app.route("/admin")
@admin_required
def admin_page():
    user = current_user()
    conn = store.connect()
    try:
        users = conn.execute(
            "SELECT id, email, username, is_admin, plan, blocked, created_at,"
            " access_expires_at, last_login, login_count FROM users"
            " ORDER BY id").fetchall()
        events = conn.execute(
            "SELECT * FROM login_events ORDER BY id DESC LIMIT 50").fetchall()
        # H1 (2026-12-10): the code hash is NEVER selected here.         # the Admin page lists requests only (user, time, expiry, used).
        # A live code is created by /admin/reset-code and shown once.
        resets = conn.execute(
            "SELECT pr.id, pr.user_id, pr.created_at, pr.expires_at,"
            " pr.used, u.email, u.username FROM password_resets pr"
            " JOIN users u ON u.id=pr.user_id"
            " ORDER BY pr.id DESC LIMIT 20").fetchall()
        audit = conn.execute(
            "SELECT a.*, u.username AS admin_name, t.username AS target_name"
            " FROM admin_audit a"
            " LEFT JOIN users u ON u.id=a.admin_id"
            " LEFT JOIN users t ON t.id=a.target_user_id"
            " ORDER BY a.id DESC LIMIT 20").fetchall()
        # Opt-in TOTP 2FA (admin only, off by default). A pending setup
        # secret lives in the session until the admin confirms it with
        # a code. It is never written to the database unconfirmed.
        totp_enabled = _totp_enabled(user)
        # L2 (2026-12-10): the pending secret lives server-side in
        # totp_pending_secrets, never in the session cookie. The session
        # holds only a flag. The secret is shown in full only on the
        # FIRST Admin page load after setup; later loads mask it (the
        # confirm form still works. The secret is read from the DB).
        totp_pending = bool(session.get("totp_pending"))
        totp_pending_secret = None
        totp_pending_shown = False
        totp_uri = None
        if totp_pending and not totp_enabled:
            _secret, _shown = _totp_pending_get(user["id"])
            if _secret is None:
                totp_pending = False
                session.pop("totp_pending", None)
            elif not _shown:
                totp_pending_secret = _secret
                _totp_pending_mark_shown(user["id"])
            else:
                totp_pending_shown = True
            if totp_pending_secret and pyotp:
                totp_uri = pyotp.TOTP(
                    totp_pending_secret).provisioning_uri(
                    name=user["email"], issuer_name="RoadxSolution")
        # M2: TOTP encryption status for the dashboard check. "ok" only
        # when a valid ROAD_TOTP_KEY is set; anything else means new
        # secrets fall back to plaintext (see SECURITY_FIXES_2026-12-10).
        totp_key_status, _totp_key_detail = _totp_key_status()
        return render_template("admin.html", user=user,
                               users=[dict(r, access_ends=(
                                   "Never" if r["is_admin"]
                                   or r["plan"] == "Lifetime"
                                   else (_format_access_end(
                                       _access_expiry(dict(r)))
                                       or "None")))
                                   for r in users],
                               events=[dict(r) for r in events],
                               resets=[dict(r) for r in resets],
                               audit=[dict(r) for r in audit],
                               totp_enabled=totp_enabled,
                               totp_pending=totp_pending,
                               totp_pending_secret=totp_pending_secret,
                               totp_pending_shown=totp_pending_shown,
                               totp_key_status=totp_key_status,
                               totp_uri=totp_uri)
    finally:
        conn.close()


@app.route("/admin/set-password", methods=["POST"])
@admin_required
def admin_set_password():
    admin = current_user()
    uid = request.form.get("user_id")
    new = request.form.get("new_password") or ""
    # L6: a non-integer user id used to raise a 500.
    try:
        uid_int = int(uid) if uid else None
    except (TypeError, ValueError):
        uid_int = None
    if not uid_int or len(new) < MIN_PASSWORD_LEN or len(new) > 128:
        flash("Select a user and a password of %d to 128 characters." % MIN_PASSWORD_LEN)
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        target = conn.execute("SELECT id FROM users WHERE id=?",
                              (uid_int,)).fetchone()
        if not target:
            flash("No such user.")
            return redirect(url_for("admin_page"))
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (generate_password_hash(new), uid_int))
        conn.commit()
    finally:
        conn.close()
    # M2 + L7: the target's other sessions die, and the change is logged.
    _bump_session_version(uid_int)
    _log_admin_action(admin["id"], uid_int, "admin_set_password")
    flash("Password updated.")
    return redirect(url_for("admin_page"))


@app.route("/admin/set-plan", methods=["POST"])
@admin_required
def admin_set_plan():
    """Give a user Lifetime access or put them back on a Demo trial.

    The admin account itself always stays Lifetime. A plan change takes
    effect on the user's next request. Plans are read fresh from the
    database on every request, so no session invalidation is needed.
    The access clock moves with the plan: Demo restarts a fresh 7-day
    trial from now, Lifetime clears the expiry. (The Admin page popup
    /admin/set-access is the full duration picker; this route stays for
    the plain Demo/Lifetime switch.)"""
    admin = current_user()
    uid = request.form.get("user_id")
    plan = (request.form.get("plan") or "").strip()
    try:
        uid_int = int(uid) if uid else None
    except (TypeError, ValueError):
        uid_int = None
    if not uid_int or plan not in ("Demo", "Lifetime"):
        flash("Select a user and a plan (Demo or Lifetime).")
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        target = conn.execute("SELECT id, is_admin FROM users WHERE id=?",
                              (uid_int,)).fetchone()
        if not target:
            flash("No such user.")
            return redirect(url_for("admin_page"))
        if target["is_admin"]:
            flash("The admin account stays Lifetime.")
            return redirect(url_for("admin_page"))
        expires = (_future_str(DEMO_TRIAL_DAYS) if plan == "Demo"
                   else None)
        conn.execute("UPDATE users SET plan=?, access_expires_at=? "
                     "WHERE id=?", (plan, expires, uid_int))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(admin["id"], uid_int,
                      "admin_set_plan_%s" % plan.lower())
    flash("Plan updated to %s." % plan)
    return redirect(url_for("admin_page"))


@app.route("/admin/set-access", methods=["POST"])
@admin_required
def admin_set_access():
    """Owner-only access-duration picker (Admin page popup).

    Choices: Demo (7-day trial), 1 month (30 days), 6 months
    (180 days), 1 year (365 days), Lifetime (never expires), or a
    custom number of months (decimals allowed. 1.5 months is 45
    days; a month is 30 days). The timer starts the moment the owner
    picks: access_expires_at is set to now + the chosen length, and
    the plan label moves with it. The admin account itself can never
    be changed. It stays Lifetime. Users never see this control:
    their Dashboard/Settings only show the read-only end date."""
    admin = current_user()
    uid = request.form.get("user_id")
    duration = (request.form.get("duration") or "").strip()
    try:
        uid_int = int(uid) if uid else None
    except (TypeError, ValueError):
        uid_int = None
    if not uid_int or duration not in (
            "demo", "1month", "6months", "1year", "lifetime", "custom"):
        flash("Select a user and an access duration.")
        return redirect(url_for("admin_page"))
    days = None
    if duration == "custom":
        try:
            months = float((request.form.get("custom_months") or "")
                          .strip())
        except (TypeError, ValueError):
            months = None
        if months is None or months <= 0 or months > 120:
            flash("Custom access must be more than 0 and at most "
                  "120 months.")
            return redirect(url_for("admin_page"))
        days = months * 30
    elif duration in ACCESS_DURATIONS:
        days = ACCESS_DURATIONS[duration]
    conn = store.connect()
    try:
        target = conn.execute("SELECT id, username, is_admin FROM users"
                              " WHERE id=?", (uid_int,)).fetchone()
        if not target:
            flash("No such user.")
            return redirect(url_for("admin_page"))
        if target["is_admin"]:
            flash("The admin account stays Lifetime.")
            return redirect(url_for("admin_page"))
        name = target["username"]
        label = ACCESS_PLAN_LABELS[duration]
        if duration == "lifetime":
            expires = None
            ends_text = "never expires"
        else:
            expires = (datetime.now() + timedelta(days=days)).strftime(
                "%Y-%m-%d %H:%M:%S")
            ends_text = "ends %s" % _format_access_end(
                datetime.strptime(expires, "%Y-%m-%d %H:%M:%S"))
        conn.execute("UPDATE users SET plan=?, access_expires_at=? "
                     "WHERE id=?", (label, expires, uid_int))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(admin["id"], uid_int,
                      "admin_set_access_%s" % duration)
    flash("Access set to %s for %s. %s." % (label, name, ends_text))
    return redirect(url_for("admin_page"))


@app.route("/admin/block-user", methods=["POST"])
@admin_required
def admin_block_user():
    """Owner block: end a user's access at once. Their data and plan
    stay untouched. Only access is disabled. So unblock restores
    exactly what they had. All of their sessions die immediately
    (session_version bump, same mechanism as a password change)."""
    admin = current_user()
    uid = request.form.get("user_id")
    try:
        uid_int = int(uid) if uid else None
    except (TypeError, ValueError):
        uid_int = None
    if not uid_int:
        flash("Select a user to block.")
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        target = conn.execute(
            "SELECT id, username, is_admin, blocked FROM users WHERE id=?",
            (uid_int,)).fetchone()
        if not target:
            flash("No such user.")
            return redirect(url_for("admin_page"))
        if target["is_admin"]:
            flash("Admin accounts cannot be blocked.")
            return redirect(url_for("admin_page"))
        if target["blocked"]:
            flash("That user is already blocked.")
            return redirect(url_for("admin_page"))
        name = target["username"]
        conn.execute("UPDATE users SET blocked=1 WHERE id=?", (uid_int,))
        conn.commit()
    finally:
        conn.close()
    _bump_session_version(uid_int)
    _log_admin_action(admin["id"], uid_int, "admin_block_user")
    flash("Access blocked for %s." % name)
    return redirect(url_for("admin_page"))


@app.route("/admin/unblock-user", methods=["POST"])
@admin_required
def admin_unblock_user():
    """Restore a blocked user's access fully. Their plan and data
    were never touched, so they come back exactly as they were. Their
    old sessions stay dead (the block's version bump is not undone),
    so they sign in fresh."""
    admin = current_user()
    uid = request.form.get("user_id")
    try:
        uid_int = int(uid) if uid else None
    except (TypeError, ValueError):
        uid_int = None
    if not uid_int:
        flash("Select a user to unblock.")
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        target = conn.execute(
            "SELECT id, username, is_admin, blocked FROM users WHERE id=?",
            (uid_int,)).fetchone()
        if not target:
            flash("No such user.")
            return redirect(url_for("admin_page"))
        if target["is_admin"]:
            flash("Admin accounts cannot be blocked.")
            return redirect(url_for("admin_page"))
        if not target["blocked"]:
            flash("That user is not blocked.")
            return redirect(url_for("admin_page"))
        name = target["username"]
        conn.execute("UPDATE users SET blocked=0 WHERE id=?", (uid_int,))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(admin["id"], uid_int, "admin_unblock_user")
    flash("Access restored for %s." % name)
    return redirect(url_for("admin_page"))


@app.route("/admin/create-user", methods=["POST"])
@admin_required
def admin_create_user():
    """Create a demo account for one person. Same rules as signup.

    The account is always plan 'Demo' (a 7-day full trial) and never an
    admin. If the admin leaves the password blank, a random 16-character
    password is generated so demo accounts never share one known
    password. It is shown to the admin ONCE in the flash message below
    (only its hash is stored), so the admin can share it with the
    person right away. A typed password still works, with the same
    8 to 128 character rule as everywhere else."""
    admin = current_user()
    email = (request.form.get("email") or "").strip().lower()[:254]
    username = (request.form.get("username") or "").strip().lower()[:50]
    password = request.form.get("password") or ""
    generated = False
    if not password:
        password = _random_demo_password()
        generated = True
    if not email or not username or \
            len(password) < MIN_PASSWORD_LEN or len(password) > 128:
        flash("Email, username and a password of %d to 128 characters are"
              " required." % MIN_PASSWORD_LEN)
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        if conn.execute("SELECT id FROM users WHERE email=? OR username=?",
                        (email, username)).fetchone():
            flash("An account with this email or username already exists.")
            return redirect(url_for("admin_page"))
        # Audit fix 4: same double-submit race as signup. Catch the
        # UNIQUE violation instead of 500'ing.
        try:
            cur = conn.execute(
                "INSERT INTO users (email, username, password_hash, is_admin,"
                " plan, created_at, access_expires_at) VALUES (?,?,?,?,?,?,?)",
                (email, username, generate_password_hash(password), 0, "Demo",
                 now_str(), _future_str(DEMO_TRIAL_DAYS)))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            flash("An account with this email or username already exists.")
            return redirect(url_for("admin_page"))
        new_id = cur.lastrowid
    finally:
        conn.close()
    _log_admin_action(admin["id"], new_id, "admin_create_demo_user")
    if generated:
        # Shown once, on this redirect only. The password is never
        # stored or displayed again. The admin shares it with the
        # person now; afterwards only a reset can give them access.
        flash("Demo account created for %s. Password: %s (shown once"
              " share it with them now)." % (username, password))
    else:
        flash("Demo account created for %s. Share the login with them."
              % username)
    return redirect(url_for("admin_page"))


@app.route("/admin/reset-code", methods=["POST"])
@admin_required
def admin_reset_code():
    """H1 (2026-12-10): generate a fresh one-time reset code for a
    pending request and show it to the admin ONCE, in a flash message
    on the redirect. Only the HASH is stored. The code is never
    written to the database, never rendered on the Admin page, and
    never shown again. The admin relays it to the user, who enters it
    on the Reset Password page within 15 minutes. Generating a new
    code invalidates any earlier live code for that user."""
    admin = current_user()
    try:
        rid = int(request.form.get("reset_id") or "")
    except (TypeError, ValueError):
        rid = None
    if not rid:
        flash("Select a reset request first.")
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        row = conn.execute(
            "SELECT pr.*, u.email, u.username FROM password_resets pr"
            " JOIN users u ON u.id=pr.user_id WHERE pr.id=?", (rid,)).fetchone()
        if not row or row["used"]:
            flash("That reset request is already used.")
            return redirect(url_for("admin_page"))
        if row["expires_at"] < now_str():
            flash("That reset request has expired. Ask the user to request"
                  " a new one from the Forgot Password page.")
            return redirect(url_for("admin_page"))
        user_id = row["user_id"]
        username = row["username"]
        conn.execute("UPDATE password_resets SET used=1"
                     " WHERE user_id=? AND used=0", (user_id,))
        code = "%06d" % secrets.randbelow(1000000)
        expires = (datetime.now()
                   + timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "INSERT INTO password_resets (user_id, code_hash, created_at,"
            " expires_at) VALUES (?,?,?,?)",
            (user_id, generate_password_hash(code), now_str(), expires))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(admin["id"], user_id, "admin_reset_code_generated")
    # Shown once, on this redirect only. The code is never stored or
    # displayed again (same pattern as the admin-generated demo password).
    flash("One-time reset code for %s: %s (shown once. Share it with"
          " them now; it expires in 15 minutes)."
          % (username, code))
    return redirect(url_for("admin_page"))


# ---------------------------------------------------------------- 2FA (TOTP)
# OPT-IN admin 2FA. Zack's choice (2026-11-21): the admin may turn it
# on, and it is NEVER enforced. There is deliberately no code path that
# requires a TOTP code when no secret is stored, and none should be
# added without Zack's explicit go-ahead: enforcing it by default could
# lock the owner out of his own admin account if the authenticator is
# lost (there is no recovery path except direct DB access). The setup
# flow stores the secret only after the admin confirms it with a
# current code, so a half-finished setup cannot lock anyone out;
# disabling requires the admin's own password.

@app.route("/admin/2fa/setup", methods=["POST"])
@admin_required
def admin_2fa_setup():
    """Start 2FA setup: generate a TOTP secret and hold it in the
    session (NOT in the database) until the admin confirms it with a
    code from their authenticator app. The secret + otpauth:// URL are
    shown on the Admin page. The admin types the secret into their
    authenticator app by hand (no QR image is generated)."""
    admin = current_user()
    if not admin["is_admin"]:
        flash("Only the admin can use two-factor authentication.")
        return redirect(url_for("admin_page"))
    if _totp_enabled(admin):
        flash("Two-factor authentication is already enabled.")
        return redirect(url_for("admin_page"))
    if pyotp is None:
        flash("Two-factor authentication is not available right now.")
        return redirect(url_for("admin_page"))
    # L2: secret goes to the server-side pending row, not the
    # session cookie. The session holds only the "setup started" flag.
    _totp_pending_set(admin["id"], pyotp.random_base32())
    session["totp_pending"] = True
    return redirect(url_for("admin_page"))


@app.route("/admin/2fa/confirm", methods=["POST"])
@admin_required
def admin_2fa_confirm():
    """Confirm 2FA setup with a current 6-digit code. Only then is the
    secret stored on the admin's account. An unconfirmed secret never
    reaches the database, so a half-finished setup cannot lock anyone
    out."""
    admin = current_user()
    if not admin["is_admin"]:
        flash("Only the admin can use two-factor authentication.")
        return redirect(url_for("admin_page"))
    pending, _shown = _totp_pending_get(admin["id"])
    if not pending or pyotp is None:
        session.pop("totp_pending", None)
        flash("Start 2FA setup first.")
        return redirect(url_for("admin_page"))
    code = request.form.get("totp_code") or ""
    if not _totp_verify(pending, code):
        flash("That code did not match. Check your authenticator app"
              " and try again.")
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        # Stored encrypted when ROAD_TOTP_KEY is configured
        # (_totp_store_secret); plaintext legacy fallback otherwise.
        conn.execute("UPDATE users SET totp_secret=? WHERE id=?",
                     (_totp_store_secret(pending), admin["id"]))
        conn.commit()
    finally:
        conn.close()
    _totp_pending_clear(admin["id"])
    session.pop("totp_pending", None)
    _log_admin_action(admin["id"], admin["id"], "admin_2fa_enabled")
    flash("Two-factor authentication enabled. Your next sign-in will"
          " ask for a code from your authenticator app.")
    return redirect(url_for("admin_page"))


@app.route("/admin/2fa/cancel", methods=["POST"])
@admin_required
def admin_2fa_cancel():
    """Drop an unconfirmed 2FA setup. Delete the server-side
    pending row, so the secret is gone, not just hidden."""
    _totp_pending_clear(current_user()["id"])
    session.pop("totp_pending", None)
    return redirect(url_for("admin_page"))


@app.route("/admin/2fa/disable", methods=["POST"])
@admin_required
def admin_2fa_disable():
    """Turn 2FA off. Requires the admin's own password as confirmation
  . A stolen session alone must not be able to strip the second
    factor. Existing sessions keep working (2FA gates sign-in, not
    active sessions), so no session bump is needed here."""
    admin = current_user()
    if not admin["is_admin"]:
        flash("Only the admin can use two-factor authentication.")
        return redirect(url_for("admin_page"))
    password = request.form.get("password") or ""
    if not check_password_hash(admin["password_hash"], password):
        flash("Password is incorrect. 2FA was not disabled.")
        return redirect(url_for("admin_page"))
    conn = store.connect()
    try:
        conn.execute("UPDATE users SET totp_secret=NULL WHERE id=?",
                     (admin["id"],))
        conn.commit()
    finally:
        conn.close()
    _log_admin_action(admin["id"], admin["id"], "admin_2fa_disabled")
    flash("Two-factor authentication disabled.")
    return redirect(url_for("admin_page"))


# ---------------------------------------------------------------- main

@app.route("/health")
def health():
    return jsonify({"ok": True, "app": "roadxsolution-mcsearch"})


if __name__ == "__main__":
    # L6: never start with the debugger on. It is remote code execution.
    if os.environ.get("FLASK_DEBUG") or \
            os.environ.get("FLASK_ENV") == "development":
        raise SystemExit(
            "Refusing to start: FLASK_DEBUG / FLASK_ENV=development is set.")
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, threaded=True, debug=False)
