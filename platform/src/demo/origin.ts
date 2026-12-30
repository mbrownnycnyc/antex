// A small stand-in "real application" for local runs and tests (the protected origin).
// It has no deception in it: every lure an attacker sees comes from the edge or the shadow.
import { createServer, type Server } from "node:http";

const page = (title: string, body: string) => `<!doctype html><html><head><meta charset="utf-8"><title>${title} - Acme Ledger</title></head><body><header><a href="/">Acme Ledger</a> | <a href="/pricing">Pricing</a> | <a href="/login">Sign in</a></header><main>${body}</main><footer>&copy; 2026 Acme Defense Example</footer></body></html>`;

export function createOrigin(): Server {
  return createServer(async (req, res) => {
    let body = "";
    for await (const c of req) { body += c; if (body.length > 65_536) break; }
    const url = new URL(req.url ?? "/", "http://origin");
    const html = (code: number, s: string) => { res.writeHead(code, { "content-type": "text/html; charset=utf-8", server: "nginx/1.18.0" }); res.end(s); };
    switch (url.pathname) {
      case "/": return html(200, page("Home", "<h1>Ledger for growing teams</h1><p>Double-entry accounting with audit trails.</p>"));
      case "/pricing": return html(200, page("Pricing", "<h1>Pricing</h1><ul><li>Team - $29</li><li>Business - $99</li></ul>"));
      case "/login":
        if (req.method === "POST") { res.writeHead(401, { "content-type": "application/json" }); return res.end(JSON.stringify({ ok: false, error: "invalid credentials" })); }
        return html(200, page("Sign in", '<form method="post"><input name="user"><input name="password" type="password"><button>Sign in</button></form>'));
      case "/api/status": res.writeHead(200, { "content-type": "application/json" }); return res.end(JSON.stringify({ ok: true, version: "7.4.2" }));
      case "/robots.txt": res.writeHead(200, { "content-type": "text/plain" }); return res.end("User-agent: *\nDisallow: /account/\n");
      default: return html(404, page("Not found", "<h1>404</h1><p>That page does not exist.</p>"));
    }
  });
}
