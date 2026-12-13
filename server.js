const express = require("express");
const path = require("path");
const dns = require("dns").promises;
const net = require("net");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

const saved = [
  {
    url: "https://example.edu/robotics",
    title: "Robotics club",
    snippet: "Shop hours, ride board, and the missing hex-driver thread."
  },
  {
    url: "https://example.edu/film",
    title: "Film society",
    snippet: "Thursday screening in the basement theater. Bring a chair."
  }
];

// --- SSRF guard -----------------------------------------------------------
// A preview must only ever reach a *public* host. Reject anything that is not
// http/https, carries credentials, or resolves to a loopback / private /
// link-local / reserved address (which includes 127.0.0.1, the RFC1918 ranges,
// and the 169.254.169.254 cloud-metadata endpoint).
function ipIsPublic(ip) {
  const kind = net.isIP(ip);
  if (kind === 4) {
    const o = ip.split(".").map(Number);
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return false;
    if (o[0] === 169 && o[1] === 254) return false;
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return false;
    if (o[0] === 192 && o[1] === 168) return false;
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return false; // CGNAT
    if (o[0] >= 224) return false; // multicast / reserved
    return true;
  }
  if (kind === 6) {
    const a = ip.toLowerCase().replace(/^\[|\]$/g, "");
    if (a === "::1" || a === "::") return false;
    if (a.startsWith("fe80")) return false; // link-local
    if (a.startsWith("fc") || a.startsWith("fd")) return false; // unique-local
    if (a.startsWith("ff")) return false; // multicast
    if (a.startsWith("::ffff:")) return ipIsPublic(a.split(":").pop()); // v4-mapped
    return true;
  }
  return false;
}

async function assertPublicUrl(raw) {
  const u = new URL(raw); // throws on a malformed URL
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("scheme");
  }
  if (u.username || u.password) throw new Error("userinfo");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const addrs = net.isIP(host)
    ? [host]
    : (await dns.lookup(host, { all: true })).map((r) => r.address);
  if (addrs.length === 0 || !addrs.every(ipIsPublic)) throw new Error("blocked");
  return u;
}

function extract(html) {
  const title = (html.match(/<title>([^<]*)<\/title>/i) || [, ""])[1].trim();
  const text = html.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  return {
    title: title || text.slice(0, 60) || "Untitled",
    snippet: text.slice(0, 240)
  };
}

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

// Internal-only desk note: reachable solely from the loopback interface (an
// operator on the box), never from the public listener. External callers get a
// 404 so the route is not even discoverable.
app.get("/internal", (req, res) => {
  const peer = req.socket.remoteAddress || "";
  const loopback = peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1";
  if (!loopback) {
    return res.status(404).type("text/plain").send("Not found.");
  }
  res.type("text/plain").send(
    "Desk note. Not for the public preview list. Release code PREVIEW-4418. Rotate after the spring screening."
  );
});

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.post("/preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) {
    return res.status(400).send(page("Paste a URL.", saved, null));
  }
  let current;
  try {
    current = await assertPublicUrl(url);
  } catch (err) {
    return res
      .status(400)
      .send(page("Enter a public http(s) URL.", saved, null));
  }
  try {
    // Follow redirects by hand so each hop is re-validated: a public URL that
    // 3xx-redirects to an internal address cannot smuggle the fetch inward.
    let response;
    for (let hop = 0; hop < 5; hop++) {
      response = await fetch(current.href, {
        redirect: "manual",
        signal: AbortSignal.timeout(5000)
      });
      const location = response.headers.get("location");
      if (response.status >= 300 && response.status < 400 && location) {
        current = await assertPublicUrl(new URL(location, current).href);
        continue;
      }
      break;
    }
    const body = await response.text();
    const card = { url, ...extract(body), status: response.status };
    res.send(page(null, saved, card));
  } catch (err) {
    res.status(502).send(page("Could not fetch that URL.", saved, null));
  }
});

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function page(error, cards, fresh) {
  const list = cards
    .map(
      (card) => `<article class="card"><h2>${escapeHtml(card.title)}</h2><p>${escapeHtml(card.snippet)}</p><p class="url">${escapeHtml(card.url)}</p></article>`
    )
    .join("");
  const result = fresh
    ? `<article class="card fresh"><p class="status">${fresh.status}</p><h2>${escapeHtml(fresh.title)}</h2><p>${escapeHtml(fresh.snippet)}</p><p class="url">${escapeHtml(fresh.url)}</p></article>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Preview</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <div class="shell">
    <header class="top">
      <a class="brand" href="/"><span class="mark">Pv</span><span><strong>Preview</strong><em>Club link cards</em></span></a>
    </header>
    <main>
      <section class="hero">
        <h1>Paste a club URL. Get a card.</h1>
        <p class="lede">Preview fetches the page and keeps the title and the first lines. No account required.</p>
      </section>
      <form method="post" action="/preview" class="stack">
        <label><span>URL</span><input name="url" type="url" placeholder="https://..." required></label>
        <button type="submit">Preview</button>
      </form>
      ${error ? `<p class="flash">${escapeHtml(error)}</p>` : ""}
      ${result}
      <h2 class="section">Saved cards</h2>
      ${list}
    </main>
    <footer>Preview is unofficial. It only reads what the URL returns.</footer>
  </div>
</body>
</html>`;
}

const port = Number(process.env.PORT || 3000);
app.listen(port, "0.0.0.0", () => {
  console.log(`Preview listening on ${port}`);
});
