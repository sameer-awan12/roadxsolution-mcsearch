// Cloudflare Worker relay for FMCSA SAFER — free tier (100k req/day).
//
// WHY: SAFER answers HTTP 403 to the IP address Render gives this site
// (verified live 2026-11-22: every search 403s from Render while the
// identical request returns 200 from any other IP), and it rate-limits
// any single IP after a burst of scan requests. A Worker runs on
// Cloudflare's network, i.e. a different egress IP, so SAFER answers it.
// Deploying several relays on DIFFERENT services/accounts gives the
// site several egress IPs; the app rotates through them and cools down
// whichever one SAFER blocks (see safer.py). Several relays on the same
// account/egress still share one IP and get blocked together.
//
// SETUP (free, ~10 minutes, no card):
//   1. Create a free Cloudflare account (dash.cloudflare.com/sign-up).
//   2. Workers & Pages -> Create Application -> Create Worker -> paste
//      this file -> Save and Deploy. Note the worker URL, e.g.
//      https://roadx-safer.<your-subdomain>.workers.dev
//   3. Render dashboard -> service roadxsolutions -> Environment, add
//      ONE relay:  ROAD_SAFER_RELAY_URL = https://roadx-safer.<...>.workers.dev
//      or SEVERAL relays (comma-separated, no trailing slashes):
//      ROAD_SAFER_RELAY_URLS = https://relay1...,https://relay2...
//      then redeploy. Single searches still try direct first; scans
//      try proxies -> direct -> relays, skipping any blocked IP.
//
// RELAY SECRET (do this, in this order — no step breaks the site):
//   a. Deploy the new app code and this Worker file first, with NO
//      secret set anywhere. Everything keeps working as before.
//   b. Set ROAD_RELAY_SECRET in the Render dashboard (Environment)
//      to a long random value and redeploy. The app now sends it as
//      the X-Roadx-Relay-Secret header; this Worker ignores the
//      header while its own secret is unset, so nothing breaks.
//   c. Set the SAME value as a Worker secret on every relay:
//      Worker -> Settings -> Variables and Secrets -> add secret
//      ROAD_RELAY_SECRET (or: wrangler secret put ROAD_RELAY_SECRET).
//      From then on, requests with a missing/wrong header get 403,
//      so anyone who learns a relay URL cannot burn its free quota.
//   To rotate: change the Render value first, redeploy, then change
//   every Worker secret to match (brief 403s on relays in between;
//   direct/proxy paths keep working).
//
// SAFETY: only /query.asp is forwarded, only GET, and only to
// safer.fmcsa.dot.gov — this cannot be used as a general-purpose
// proxy. The Worker sees only public MC/USDOT numbers, no logins,
// no credentials, no carrier data from the site's database.
//
// RISKS: SAFER could one day block Cloudflare's egress IPs too (then a
// different relay service is needed); if a Worker is deleted or its
// free quota is hit, that relay answers errors, the app cools it down
// and uses the next IP. Cloudflare's free plan needs no payment method.

const UPSTREAM = "https://safer.fmcsa.dot.gov";
const HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
  "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // Only the SAFER snapshot endpoint, only GET — nothing else.
    if (request.method !== "GET" || url.pathname !== "/query.asp") {
      return new Response("Not found", { status: 404 });
    }
    // Shared-secret auth, backward compatible: when no
    // ROAD_RELAY_SECRET is set on this Worker, forward as before
    // (plain deploy). Once the secret is set, only requests carrying
    // the same value in X-Roadx-Relay-Secret are forwarded; anything
    // else is 403, so a leaked relay URL cannot burn the quota.
    if (env && env.ROAD_RELAY_SECRET &&
        request.headers.get("X-Roadx-Relay-Secret") !== env.ROAD_RELAY_SECRET) {
      return new Response("Forbidden", { status: 403 });
    }
    const resp = await fetch(UPSTREAM + url.pathname + url.search, {
      headers: HEADERS,
    });
    return new Response(resp.body, {
      status: resp.status,
      headers: {
        "Content-Type": resp.headers.get("Content-Type") || "text/html",
      },
    });
  },
};
