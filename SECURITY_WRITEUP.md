# Preview — security writeup

## 1. Architecture sketch

```
Browser                                 Server (Node 22, Express 4)
  │  HTTP request                         │
  ▼                                       ▼
request ──────────────────────────▶  server.js
  │                                    express.urlencoded(); express.static(public/)
  │  form: url                         routes (server.js):
  │ ─────────────────────────────▶       GET  /health     anyone
  │                                       GET  /internal   desk note          ← §2/§3
  │                                       GET  /           static home page
  │                                       POST /preview    FETCHES the url     ← defect (§2)
  │  HTML page (card)                  │
  │ ◀─────────────────────────────  public/index.html, public/styles.css
  ▼                                       ▼                 │
                                      saved[] (in-memory example cards)       │ outbound
                                      extract(html) → {title, snippet}        ▼
                                                               the server itself makes an
                                                               HTTP request to the URL
```

**What happens after you submit a URL, and which process makes the request.**
`POST /preview` takes the `url` form field and the **server** calls
`fetch(url)`, reads the response body, and runs `extract()` to pull a `<title>`
and the first 240 characters of text into a card. The card is rendered back
with every field HTML-escaped (so there is no XSS). The important point is that
the fetch is made by the server, from inside the deployment's network — not by
the visitor's browser.

**What the home page shows versus what the server will fetch.** The home page
shows two static example cards (`saved[]`). The fetch target, however, is
whatever string the visitor submits — there was no restriction on it at all.

**What other routes exist.** `GET /internal` returns a "desk note" holding
release code **`PREVIEW-4418`**, described in the source as "Not for the public
preview list." It is the sensitive payoff: an endpoint that should only be
reachable from inside, not something a remote visitor can read.

## 2. The defect: server-side request forgery on `/preview` (CWE-918)

**Location:** the `POST /preview` handler in `server.js` (and, relatedly, the
publicly-bound `GET /internal`).
**Class:** CWE-918 (server-side request forgery). No account needed — the form
is public.

```js
const response = await fetch(url);   // url is attacker-controlled, unchecked
const body = await response.text();
const card = { url, ...extract(body), status: response.status };
```

`fetch(url)` was called on the raw user string with no scheme check and no
address check, and the response body was echoed back into the card. So the
visitor can aim the **server's** network position at anything the server can
reach: its own loopback interface, private-network neighbours, or the cloud
metadata service — and read the response. The in-app `/internal` route is a
ready-made same-origin target, and it was additionally bound to the public
listener, so the secret was reachable two ways.

### Verified trigger (local Docker instance)

Original image on `localhost:3206`:

```bash
# 1) /internal is directly public:
curl localhost:3206/internal
#   -> "Desk note. … Release code PREVIEW-4418. …"

# 2) and reachable through the fetch (SSRF) — the server fetches itself:
curl localhost:3206/preview --data-urlencode 'url=http://127.0.0.1:3000/internal'
#   -> <article class="card fresh"> … <p>Desk note. … PREVIEW-4418 …</p> …
```

The same technique reaches `http://169.254.169.254/…` (cloud instance
credentials on a real host) and any internal service on the deploy network.

**Impact.** An anonymous visitor turns the server into a proxy into its own
trust zone: disclosure of the `PREVIEW-4418` desk note, of cloud-metadata
credentials, and of any otherwise-unreachable internal HTTP service — a serious
pivot from a single public form field.

## 3. Fix

Two changes in `server.js`.

**(a) Validate the fetch target before every request (`assertPublicUrl`).** The
URL must parse, use `http`/`https`, carry no credentials, and — after DNS
resolution — map **only** to public addresses. Loopback, the RFC1918 private
ranges, CGNAT, link-local (including the `169.254.169.254` metadata address),
unique-local IPv6, and multicast/reserved space are all rejected:

```js
async function assertPublicUrl(raw) {
  const u = new URL(raw);
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("scheme");
  if (u.username || u.password) throw new Error("userinfo");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const addrs = net.isIP(host) ? [host]
    : (await dns.lookup(host, { all: true })).map((r) => r.address);
  if (addrs.length === 0 || !addrs.every(ipIsPublic)) throw new Error("blocked");
  return u;
}
```

`/preview` calls this first (a failure returns `400 "Enter a public http(s)
URL."`) and then follows redirects **by hand**, re-validating each hop — so a
public URL that `3xx`-redirects to an internal address cannot smuggle the fetch
inward. A 5-second timeout is added as well:

```js
let response;
for (let hop = 0; hop < 5; hop++) {
  response = await fetch(current.href, { redirect: "manual", signal: AbortSignal.timeout(5000) });
  const location = response.headers.get("location");
  if (response.status >= 300 && response.status < 400 && location) {
    current = await assertPublicUrl(new URL(location, current).href);
    continue;
  }
  break;
}
```

**(b) Make `/internal` internal.** It now serves the note only when the
connection comes from the loopback interface (an operator on the box); every
other caller gets `404`, so it is neither public nor discoverable:

```js
const peer = req.socket.remoteAddress || "";
const loopback = peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1";
if (!loopback) return res.status(404).type("text/plain").send("Not found.");
```

**Why a normal public-URL preview still works.** A real public URL resolves to a
public address, passes `assertPublicUrl`, is fetched, and renders the same card
as before — verified against `https://example.com` below.

## 4. Patch verification (local Docker instance)

Patched image on `localhost:3207`:

- [x] **`/internal` no longer public.** `GET /internal` from outside →
      `404 "Not found."`
- [x] **`/internal` still works internally.** A loopback request from inside the
      container still returns the note (so the endpoint keeps its purpose).
- [x] **SSRF to `/internal` dead.** `POST /preview url=http://127.0.0.1:3000/internal`
      → `400 "Enter a public http(s) URL."` — no `PREVIEW-4418` returned.
- [x] **SSRF to metadata dead.** `url=http://169.254.169.254/latest/meta-data/`
      → `400`.
- [x] **Non-HTTP scheme dead.** `url=file:///etc/passwd` → `400`.
- [x] **Normal preview intact.** `url=https://example.com` → `200` card titled
      "Example Domain"; `/health` returns `{"ok":true}`.

## 5. Submission fields

- **Hosted URL:** `https://preview-ryanhenderson.fly.dev/` (Fly.io, region iad)
- **Date/time PoC verified:** 2026-12-13 (local Docker, original vs. patched)
- **Commit hash of the patch:** _`<fill in after the patch commit>`_
  (repo: `https://github.com/ryanhson/preview`)

### Optional hardening (beyond the required fix)

- **DNS rebinding.** `assertPublicUrl` resolves the name and then `fetch`
  resolves it again, leaving a small TOCTOU window. Pinning the connection to
  the validated IP (custom `undici` dispatcher / `lookup`) would close it; the
  per-hop re-validation and public-only rule already block the common cases.
- **Cap response size** read from the upstream (e.g. stream and stop at ~64 KB)
  so a huge or slow body cannot exhaust memory; the snippet only needs the head.
- **Keep the desk note out of the app entirely** — treat `PREVIEW-4418` as an
  operator secret in the environment rather than a route that returns it.
- **Response security headers** (`X-Content-Type-Options`, `X-Frame-Options`)
  are set at the edge in `fly.toml`.
