import { createServer, type ServerResponse } from "node:http";
import { config } from "./config.js";
import { entries } from "./log.js";
import { callApi, callback, login, refresh, reset, session } from "./app.js";
import { mask, note } from "./log.js";

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function redirect(res: ServerResponse, to: string): void {
  res.writeHead(302, { Location: to }).end();
}

function page(): string {
  const t = session.tokens;
  const status = t
    ? `<p>Logged in. <b>token_type:</b> ${esc(t.token_type)} · <b>access token:</b> ${esc(mask(t.access_token))} · <b>refresh token:</b> ${
        t.refresh_token ? esc(mask(t.refresh_token)) : "none"
      } · <b>instance:</b> ${esc(t.instance_url)}</p>`
    : "<p>Not logged in.</p>";
  const log = entries
    .map((e) => {
      const req = e.request.method === "-" ? "" : `<h4>Request</h4><pre>${esc(`${e.request.method} ${e.request.url}\n`)}${esc(
        Object.entries(e.request.headers).map(([k, v]) => `${k}: ${v}`).join("\n"),
      )}${e.request.body ? "\n\n" + esc(e.request.body) : ""}</pre>`;
      const resp = e.response
        ? `<h4>Response ${e.response.status}</h4><pre>${esc(
            Object.entries(e.response.headers).filter(([k]) => /^(dpop-nonce|www-authenticate|content-type)$/i.test(k)).map(([k, v]) => `${k}: ${v}`).join("\n"),
          )}\n\n${esc(e.response.body)}</pre>`
        : "";
      const n = e.note ? `<p class="note">${esc(e.note)}</p>` : "";
      return `<details${e === entries[0] ? " open" : ""}><summary>${esc(e.time.slice(11, 19))} · ${esc(e.title)}</summary>${n}${req}${resp}</details>`;
    })
    .join("");
  return `<!doctype html><meta charset="utf-8"><title>ECA DPoP PoC</title>
<style>body{font:15px system-ui;max-width:980px;margin:2rem auto;padding:0 1rem}pre{background:#f4f4f4;padding:.6rem;overflow:auto;white-space:pre-wrap;word-break:break-all}
a.b{display:inline-block;margin:.2rem .4rem .2rem 0;padding:.4rem .8rem;border:1px solid #888;border-radius:6px;text-decoration:none;color:inherit}
summary{cursor:pointer;font-weight:600;margin-top:.8rem}.note{color:#a60}</style>
<h1>External Client App: web server flow with PKCE, DPoP and refresh token rotation</h1>
<p>Login URL: ${esc(config.loginUrl)} · client: ${esc(mask(config.clientId))} · DPoP: <b>${config.useDpop ? "on" : "off"}</b> · callback: ${esc(config.redirectUri)}</p>
${status}
<p><a class="b" href="/login">1. Log in</a><a class="b" href="/api">3. Call REST API</a><a class="b" href="/api-bearer">3b. Bearer, no proof</a><a class="b" href="/api-dpop-no-proof">3c. DPoP scheme, no proof</a><a class="b" href="/api-bearer-with-proof">3d. Bearer scheme, with proof</a>
<a class="b" href="/refresh">4. Refresh</a><a class="b" href="/refresh-old">4b. Replay old refresh token</a><a class="b" href="/reset">Reset</a></p>
<p><small>Newest first. Secrets are masked; DPoP proofs are shown decoded. Replaying an old refresh token may revoke the current one: log in again afterwards.</small></p>
${log || "<p>No requests yet.</p>"}`;
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${config.port}`);
  try {
    switch (url.pathname) {
      case "/":
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(page());
        return;
      case "/login":
        return redirect(res, login());
      case "/callback": {
        const error = url.searchParams.get("error");
        if (error) note("2. Callback", `Authorization failed: ${error}: ${url.searchParams.get("error_description") ?? ""}`);
        else await callback(url.searchParams.get("code") ?? "", url.searchParams.get("state"));
        return redirect(res, "/");
      }
      case "/api":
        await callApi("proper");
        return redirect(res, "/");
      case "/api-bearer":
        await callApi("bearer");
        return redirect(res, "/");
      case "/api-dpop-no-proof":
        await callApi("dpop-no-proof");
        return redirect(res, "/");
      case "/api-bearer-with-proof":
        await callApi("bearer-with-proof");
        return redirect(res, "/");
      case "/refresh":
        await refresh(false);
        return redirect(res, "/");
      case "/refresh-old":
        await refresh(true);
        return redirect(res, "/");
      case "/reset":
        reset();
        entries.length = 0;
        return redirect(res, "/");
      default:
        res.writeHead(404).end("Not found");
    }
  } catch (err) {
    note("Error", String(err));
    redirect(res, "/");
  }
}).listen(config.port, "127.0.0.1", () => {
  console.log(`Open http://localhost:${config.port}  (callback ${config.redirectUri})`);
});
